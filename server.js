const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_kanban_jwt_key_2026';

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// File Paths
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const BOARDS_FILE = path.join(__dirname, 'data', 'boards.json');
const TASKS_FILE = path.join(__dirname, 'data', 'tasks.json');
const REVOKED_TOKENS_FILE = path.join(__dirname, 'data', 'revoked_tokens.json');

// File Operation Mutex / Queue to prevent write race conditions
const fileQueues = {};

function enqueueFileOp(filePath, fn) {
  if (!fileQueues[filePath]) {
    fileQueues[filePath] = Promise.resolve();
  }
  fileQueues[filePath] = fileQueues[filePath].then(fn).catch(err => {
    console.error(`Erro na operação de arquivo (${filePath}):`, err);
    throw err;
  });
  return fileQueues[filePath];
}

function readJsonFile(filePath, defaultVal = []) {
  return enqueueFileOp(filePath, async () => {
    try {
      if (!fs.existsSync(filePath)) {
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        fs.writeFileSync(filePath, JSON.stringify(defaultVal, null, 2), 'utf-8');
        return defaultVal;
      }
      const raw = fs.readFileSync(filePath, 'utf-8');
      return JSON.parse(raw);
    } catch (err) {
      console.error(`Erro ao ler JSON de ${filePath}:`, err);
      return defaultVal;
    }
  });
}

function writeJsonFile(filePath, data) {
  return enqueueFileOp(filePath, async () => {
    try {
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf-8');
      return true;
    } catch (err) {
      console.error(`Erro ao escrever JSON em ${filePath}:`, err);
      throw err;
    }
  });
}

// Data Migration and Initialization
async function initializeData() {
  const users = await readJsonFile(USERS_FILE, []);
  let legacyUser = users.find(u => u.email === 'usuario_legado@kanban.com');

  if (!legacyUser) {
    const salt = await bcrypt.genSalt(10);
    const senhaHash = await bcrypt.hash('legado123', salt);
    legacyUser = {
      id: 'usr-legacy-001',
      nome: 'Usuário Legado',
      email: 'usuario_legado@kanban.com',
      senhaHash: senhaHash,
      criadoEm: new Date().toISOString()
    };
    users.push(legacyUser);
    await writeJsonFile(USERS_FILE, users);
    console.log('⚡ Usuário legado criado com sucesso: usuario_legado@kanban.com / legado123');
  }

  // Migrate Boards (associating unassigned boards/columns to legacyUser)
  const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
  let boardsModified = false;

  boardsData.kanbans = boardsData.kanbans.map(k => {
    if (!k.userId) {
      k.userId = legacyUser.id;
      boardsModified = true;
    }
    return k;
  });

  boardsData.columns = boardsData.columns.map(c => {
    if (!c.userId) {
      c.userId = legacyUser.id;
      boardsModified = true;
    }
    return c;
  });

  if (boardsModified) {
    await writeJsonFile(BOARDS_FILE, boardsData);
    console.log('⚡ Quadros existentes migrados com sucesso para o Usuário Legado.');
  }

  // Migrate Tasks
  const tasks = await readJsonFile(TASKS_FILE, []);
  let tasksModified = false;

  const updatedTasks = tasks.map(t => {
    if (!t.userId) {
      t.userId = legacyUser.id;
      tasksModified = true;
    }
    return t;
  });

  if (tasksModified) {
    await writeJsonFile(TASKS_FILE, updatedTasks);
    console.log('⚡ Tarefas existentes migradas com sucesso para o Usuário Legado.');
  }
}

// Cleanup expired revoked tokens
async function cleanupRevokedTokens() {
  const revoked = await readJsonFile(REVOKED_TOKENS_FILE, []);
  const now = Date.now();
  const validRevoked = revoked.filter(r => r.expiresAt > now);
  if (validRevoked.length !== revoked.length) {
    await writeJsonFile(REVOKED_TOKENS_FILE, validRevoked);
  }
}

// Auth Middleware
async function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Acesso negado. Token de autenticação não fornecido.' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    // Check revoked tokens list
    const revokedTokens = await readJsonFile(REVOKED_TOKENS_FILE, []);
    const isRevoked = revokedTokens.some(r => r.jti === decoded.jti);

    if (isRevoked) {
      return res.status(401).json({ error: 'Sessão encerrada ou token invalidado. Por favor, faça login novamente.' });
    }

    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token inválido ou expirado. Por favor, faça login novamente.' });
  }
}

/* ==========================================================================
   AUTH ROUTES
   ========================================================================== */

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nome, email, senha } = req.body;

    if (!nome || !email || !senha) {
      return res.status(400).json({ error: 'Preencha todos os campos obrigatórios (nome, email e senha).' });
    }

    if (senha.length < 6) {
      return res.status(400).json({ error: 'A senha deve conter no mínimo 6 caracteres.' });
    }

    const users = await readJsonFile(USERS_FILE, []);
    const existingUser = users.find(u => u.email.toLowerCase() === email.trim().toLowerCase());
    if (existingUser) {
      return res.status(400).json({ error: 'Este e-mail já está cadastrado no sistema.' });
    }

    const salt = await bcrypt.genSalt(10);
    const senhaHash = await bcrypt.hash(senha, salt);
    const userId = 'usr-' + uuidv4();

    const newUser = {
      id: userId,
      nome: nome.trim(),
      email: email.trim().toLowerCase(),
      senhaHash,
      criadoEm: new Date().toISOString()
    };

    users.push(newUser);
    await writeJsonFile(USERS_FILE, users);

    // Create Default Initial Board for new User
    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const defaultKanbanId = 'k-' + uuidv4();

    const defaultKanban = {
      id: defaultKanbanId,
      userId: userId,
      name: 'Meu Quadro Kanban',
      color: '#6366f1',
      icon: '🚀',
      createdAt: new Date().toISOString()
    };

    const defaultColumns = [
      { id: `col-todo-${defaultKanbanId}`, kanbanId: defaultKanbanId, userId: userId, title: 'A Fazer', isFixed: true, type: 'todo', order: 0 },
      { id: `col-doing-${defaultKanbanId}`, kanbanId: defaultKanbanId, userId: userId, title: 'Fazendo', isFixed: true, type: 'in_progress', order: 1 },
      { id: `col-done-${defaultKanbanId}`, kanbanId: defaultKanbanId, userId: userId, title: 'Feitas', isFixed: true, type: 'done', order: 2 }
    ];

    boardsData.kanbans.push(defaultKanban);
    boardsData.columns.push(...defaultColumns);
    await writeJsonFile(BOARDS_FILE, boardsData);

    // Generate JWT
    const jti = uuidv4();
    const token = jwt.sign(
      { jti, userId: newUser.id, nome: newUser.nome, email: newUser.email },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    return res.status(201).json({
      message: 'Usuário cadastrado com sucesso!',
      token,
      user: { id: newUser.id, nome: newUser.nome, email: newUser.email }
    });
  } catch (err) {
    console.error('Erro ao registrar usuário:', err);
    return res.status(500).json({ error: 'Erro interno ao realizar cadastro.' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, senha } = req.body;

    if (!email || !senha) {
      return res.status(400).json({ error: 'Informe e-mail e senha para acessar.' });
    }

    const users = await readJsonFile(USERS_FILE, []);
    const user = users.find(u => u.email.toLowerCase() === email.trim().toLowerCase());

    if (!user) {
      return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
    }

    const isMatch = await bcrypt.compare(senha, user.senhaHash);
    if (!isMatch) {
      return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
    }

    const jti = uuidv4();
    const token = jwt.sign(
      { jti, userId: user.id, nome: user.nome, email: user.email },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    return res.json({
      message: 'Login realizado com sucesso!',
      token,
      user: { id: user.id, nome: user.nome, email: user.email }
    });
  } catch (err) {
    console.error('Erro no login:', err);
    return res.status(500).json({ error: 'Erro interno no servidor ao realizar login.' });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  try {
    const { jti, exp } = req.user;
    const revokedTokens = await readJsonFile(REVOKED_TOKENS_FILE, []);

    revokedTokens.push({
      jti,
      expiresAt: exp ? exp * 1000 : Date.now() + 2 * 3600 * 1000,
      revokedAt: new Date().toISOString()
    });

    await writeJsonFile(REVOKED_TOKENS_FILE, revokedTokens);
    cleanupRevokedTokens();

    return res.json({ message: 'Logout efetuado com sucesso. Token invalidado.' });
  } catch (err) {
    console.error('Erro no logout:', err);
    return res.status(500).json({ error: 'Erro ao processar logout.' });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  return res.json({
    user: {
      id: req.user.userId,
      nome: req.user.nome,
      email: req.user.email
    }
  });
});

/* ==========================================================================
   DATA ROUTES (USER ISOLATED)
   ========================================================================== */

// GET /api/data - Retorna estado completo do usuário logado
app.get('/api/data', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const allTasks = await readJsonFile(TASKS_FILE, []);

    const userKanbans = boardsData.kanbans.filter(k => k.userId === userId);
    const userColumns = boardsData.columns.filter(c => c.userId === userId);
    const userTasks = allTasks.filter(t => t.userId === userId);

    let activeKanbanId = userKanbans.length > 0 ? userKanbans[0].id : null;

    return res.json({
      activeKanbanId,
      kanbans: userKanbans,
      columns: userColumns,
      tasks: userTasks
    });
  } catch (err) {
    console.error('Erro ao buscar dados do usuário:', err);
    return res.status(500).json({ error: 'Erro ao carregar dados do Kanban.' });
  }
});

// POST /api/kanbans - Criar novo Kanban
app.post('/api/kanbans', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const { name, color, icon } = req.body;

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const newKanbanId = 'k-' + uuidv4();

    const newKanban = {
      id: newKanbanId,
      userId,
      name: name || 'Novo Kanban',
      color: color || '#6366f1',
      icon: icon || '📋',
      createdAt: new Date().toISOString()
    };

    const fixedColumns = [
      { id: `col-todo-${newKanbanId}`, kanbanId: newKanbanId, userId, title: 'A Fazer', isFixed: true, type: 'todo', order: 0 },
      { id: `col-doing-${newKanbanId}`, kanbanId: newKanbanId, userId, title: 'Fazendo', isFixed: true, type: 'in_progress', order: 1 },
      { id: `col-done-${newKanbanId}`, kanbanId: newKanbanId, userId, title: 'Feitas', isFixed: true, type: 'done', order: 2 }
    ];

    boardsData.kanbans.push(newKanban);
    boardsData.columns.push(...fixedColumns);
    await writeJsonFile(BOARDS_FILE, boardsData);

    return res.status(201).json({ kanban: newKanban, columns: fixedColumns });
  } catch (err) {
    console.error('Erro ao criar kanban:', err);
    return res.status(500).json({ error: 'Erro ao criar quadro.' });
  }
});

// PUT /api/kanbans/:id - Atualizar Kanban
app.put('/api/kanbans/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const kanbanId = req.params.id;
    const { name, color, icon } = req.body;

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const kanban = boardsData.kanbans.find(k => k.id === kanbanId && k.userId === userId);

    if (!kanban) {
      return res.status(404).json({ error: 'Quadro não encontrado ou sem permissão.' });
    }

    if (name) kanban.name = name;
    if (color) kanban.color = color;
    if (icon) kanban.icon = icon;

    await writeJsonFile(BOARDS_FILE, boardsData);
    return res.json({ kanban });
  } catch (err) {
    console.error('Erro ao atualizar kanban:', err);
    return res.status(500).json({ error: 'Erro ao atualizar quadro.' });
  }
});

// DELETE /api/kanbans/:id - Deletar Kanban
app.delete('/api/kanbans/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const kanbanId = req.params.id;

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const userKanbans = boardsData.kanbans.filter(k => k.userId === userId);

    if (userKanbans.length <= 1) {
      return res.status(400).json({ error: 'Não é possível excluir o único Kanban existente.' });
    }

    boardsData.kanbans = boardsData.kanbans.filter(k => !(k.id === kanbanId && k.userId === userId));
    boardsData.columns = boardsData.columns.filter(c => !(c.kanbanId === kanbanId && c.userId === userId));
    await writeJsonFile(BOARDS_FILE, boardsData);

    const tasks = await readJsonFile(TASKS_FILE, []);
    const updatedTasks = tasks.filter(t => !(t.kanbanId === kanbanId && t.userId === userId));
    await writeJsonFile(TASKS_FILE, updatedTasks);

    return res.json({ message: 'Quadro e suas tarefas excluídos com sucesso.' });
  } catch (err) {
    console.error('Erro ao excluir kanban:', err);
    return res.status(500).json({ error: 'Erro ao excluir quadro.' });
  }
});

// POST /api/columns - Criar Coluna Customizada
app.post('/api/columns', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const { kanbanId, title } = req.body;

    if (!title || !title.trim()) {
      return res.status(400).json({ error: 'Título da coluna é obrigatório.' });
    }

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const kanban = boardsData.kanbans.find(k => k.id === kanbanId && k.userId === userId);

    if (!kanban) {
      return res.status(404).json({ error: 'Quadro não encontrado.' });
    }

    const kanbanCols = boardsData.columns.filter(c => c.kanbanId === kanbanId && c.userId === userId);
    const newColId = 'col-custom-' + uuidv4();

    const newCol = {
      id: newColId,
      kanbanId,
      userId,
      title: title.trim(),
      isFixed: false,
      type: 'custom',
      order: kanbanCols.length
    };

    boardsData.columns.push(newCol);
    await writeJsonFile(BOARDS_FILE, boardsData);

    return res.status(201).json({ column: newCol });
  } catch (err) {
    console.error('Erro ao criar coluna:', err);
    return res.status(500).json({ error: 'Erro ao criar coluna.' });
  }
});

// PUT /api/columns/:id - Renomear Coluna
app.put('/api/columns/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const columnId = req.params.id;
    const { title } = req.body;

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const col = boardsData.columns.find(c => c.id === columnId && c.userId === userId);

    if (!col) {
      return res.status(404).json({ error: 'Coluna não encontrada.' });
    }

    if (col.isFixed) {
      return res.status(400).json({ error: 'Colunas fixas não podem ser renomeadas.' });
    }

    if (title) col.title = title.trim();
    await writeJsonFile(BOARDS_FILE, boardsData);

    return res.json({ column: col });
  } catch (err) {
    console.error('Erro ao editar coluna:', err);
    return res.status(500).json({ error: 'Erro ao editar coluna.' });
  }
});

// DELETE /api/columns/:id - Deletar Coluna
app.delete('/api/columns/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const columnId = req.params.id;

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const col = boardsData.columns.find(c => c.id === columnId && c.userId === userId);

    if (!col) {
      return res.status(404).json({ error: 'Coluna não encontrada.' });
    }

    if (col.isFixed) {
      return res.status(400).json({ error: 'Colunas fixas não podem ser excluídas.' });
    }

    boardsData.columns = boardsData.columns.filter(c => !(c.id === columnId && c.userId === userId));
    await writeJsonFile(BOARDS_FILE, boardsData);

    const tasks = await readJsonFile(TASKS_FILE, []);
    const updatedTasks = tasks.filter(t => !(t.columnId === columnId && t.userId === userId));
    await writeJsonFile(TASKS_FILE, updatedTasks);

    return res.json({ message: 'Coluna excluída com sucesso.' });
  } catch (err) {
    console.error('Erro ao excluir coluna:', err);
    return res.status(500).json({ error: 'Erro ao excluir coluna.' });
  }
});

// POST /api/tasks - Criar Tarefa
app.post('/api/tasks', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const { kanbanId, columnId, title, description, dueDate } = req.body;

    if (!title || !title.trim()) {
      return res.status(400).json({ error: 'Título da tarefa é obrigatório.' });
    }

    const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
    const column = boardsData.columns.find(c => c.id === columnId && c.userId === userId);

    const newTask = {
      id: 'task-' + uuidv4(),
      kanbanId,
      columnId,
      userId,
      title: title.trim(),
      description: description ? description.trim() : '',
      dueDate: dueDate ? new Date(dueDate).toISOString() : new Date(Date.now() + 86400000).toISOString(),
      createdAt: new Date().toISOString(),
      completedAt: null
    };

    if (column && (column.type === 'done' || column.title.toLowerCase() === 'feitas')) {
      newTask.completedAt = new Date().toISOString();
    }

    const tasks = await readJsonFile(TASKS_FILE, []);
    tasks.push(newTask);
    await writeJsonFile(TASKS_FILE, tasks);

    return res.status(201).json({ task: newTask });
  } catch (err) {
    console.error('Erro ao criar tarefa:', err);
    return res.status(500).json({ error: 'Erro ao criar tarefa.' });
  }
});

// PUT /api/tasks/:id - Atualizar Tarefa
app.put('/api/tasks/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const taskId = req.params.id;
    const { title, description, dueDate, columnId } = req.body;

    const tasks = await readJsonFile(TASKS_FILE, []);
    const task = tasks.find(t => t.id === taskId && t.userId === userId);

    if (!task) {
      return res.status(404).json({ error: 'Tarefa não encontrada.' });
    }

    if (title !== undefined) task.title = title.trim();
    if (description !== undefined) task.description = description.trim();
    if (dueDate !== undefined) task.dueDate = new Date(dueDate).toISOString();

    if (columnId !== undefined && columnId !== task.columnId) {
      const boardsData = await readJsonFile(BOARDS_FILE, { activeKanbanId: '', kanbans: [], columns: [] });
      const targetCol = boardsData.columns.find(c => c.id === columnId && c.userId === userId);

      if (targetCol) {
        task.columnId = columnId;
        const isDoneColumn = targetCol.type === 'done' || targetCol.title.toLowerCase() === 'feitas';
        if (isDoneColumn) {
          if (!task.completedAt) task.completedAt = new Date().toISOString();
        } else {
          task.completedAt = null;
        }
      }
    }

    await writeJsonFile(TASKS_FILE, tasks);
    return res.json({ task });
  } catch (err) {
    console.error('Erro ao atualizar tarefa:', err);
    return res.status(500).json({ error: 'Erro ao atualizar tarefa.' });
  }
});

// DELETE /api/tasks/:id - Deletar Tarefa
app.delete('/api/tasks/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.userId;
    const taskId = req.params.id;

    const tasks = await readJsonFile(TASKS_FILE, []);
    const updatedTasks = tasks.filter(t => !(t.id === taskId && t.userId === userId));

    await writeJsonFile(TASKS_FILE, updatedTasks);
    return res.json({ message: 'Tarefa excluída com sucesso.' });
  } catch (err) {
    console.error('Erro ao excluir tarefa:', err);
    return res.status(500).json({ error: 'Erro ao excluir tarefa.' });
  }
});

// Start Server
initializeData().then(() => {
  app.listen(PORT, () => {
    console.log(`=======================================================`);
    console.log(`🚀 KanbanFlow Server rodando em http://localhost:${PORT}`);
    console.log(`=======================================================`);
  });
}).catch(err => {
  console.error('Falha crítica ao inicializar servidor:', err);
});

const vscode = require('vscode');
const cp = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

let agentProcess = null;
let outputChannel = null;
let statusBar = null;
let currentWorkspaceRoot = null;
const ACCOUNT_SECRET_KEY = 'sentinela.account.v1';
const WORKSPACE_BINDINGS_KEY = 'sentinela.workspace.bindings.v1';

function getWorkspaceRoot() {
  const folders = vscode.workspace.workspaceFolders || [];
  const activeEditorPath = vscode.window.activeTextEditor?.document?.uri?.fsPath;
  if (activeEditorPath) {
    const activeFolder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(activeEditorPath));
    if (activeFolder?.uri?.fsPath) {
      return activeFolder.uri.fsPath;
    }
  }

  return folders.length > 0 ? folders[0].uri.fsPath : null;
}

function uniquePaths(paths) {
  return [...new Set(paths.filter(Boolean).map(item => path.resolve(item)))]
}

function buildAgentSearchRoots(context, workspaceRoot, configured) {
  const roots = []

  if (configured) {
    roots.push(configured)
  }

  if (workspaceRoot) {
    roots.push(
      path.resolve(workspaceRoot, 'sentinela-agent-node'),
      path.resolve(workspaceRoot, 'sentinela-agent-node-main'),
      path.resolve(workspaceRoot, '..', 'sentinela-agent-node'),
      path.resolve(workspaceRoot, '..', 'sentinela-agent-node-main'),
      path.resolve(workspaceRoot, '..', 'TccLocal-main', 'sentinela-agent-node'),
      path.resolve(workspaceRoot, '..', 'TccLocal-main', 'sentinela-agent-node-main'),
    )
  }

  roots.push(
    path.resolve(context.extensionPath, '..', 'sentinela-agent-node'),
    path.resolve(context.extensionPath, '..', 'sentinela-agent-node-main'),
    path.resolve(context.extensionPath, '..', '..', 'sentinela-agent-node'),
    path.resolve(context.extensionPath, '..', '..', 'sentinela-agent-node-main'),
  )

  return uniquePaths(roots)
}

function describeAgentSearch(context, workspaceRoot, configured) {
  const roots = buildAgentSearchRoots(context, workspaceRoot, configured)
  return roots.join('\n')
}

function normalizeApiBaseUrl(value) {
  const raw = String(value || '').trim().replace(/\/+$/, '')
  if (!raw) {
    return 'http://localhost:8080/api/v1'
  }

  try {
    const url = new URL(raw)
    if (!url.pathname || url.pathname === '/') {
      url.pathname = '/api/v1'
    }
    return url.toString().replace(/\/+$/, '')
  } catch {
    return 'http://localhost:8080/api/v1'
  }
}

async function resolveApiBaseUrl() {
  const config = vscode.workspace.getConfiguration('sentinela')
  const configured = normalizeApiBaseUrl(config.get('apiBaseUrl'))
  const fallback = 'http://localhost:8080/api/v1'

  const candidates = uniquePaths([configured, fallback])
  for (const candidate of candidates) {
    try {
      const res = await fetch(`${candidate}/ping`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      })
      if (res.ok) {
        return candidate
      }
    } catch {
      // Try next candidate.
    }
  }

  appendLine(`[Sentinela] Nao consegui validar a API local. Usando fallback: ${fallback}`)
  return fallback
}

function ensureOutputChannel() {
  if (!outputChannel) {
    outputChannel = vscode.window.createOutputChannel('Sentinela');
  }
  return outputChannel;
}

function ensureStatusBar() {
  if (!statusBar) {
    statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBar.command = 'sentinela.showStatus';
    statusBar.show();
  }
  return statusBar;
}

function appendLine(message) {
  ensureOutputChannel().appendLine(message);
}

function setRunningState(state, tooltip) {
  const bar = ensureStatusBar();
  bar.text = state;
  bar.tooltip = tooltip;
  bar.show();
}

async function loadAccount(context) {
  try {
    const raw = await context.secrets.get(ACCOUNT_SECRET_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

async function saveAccount(context, account) {
  await context.secrets.store(ACCOUNT_SECRET_KEY, JSON.stringify(account));
}

async function clearAccount(context) {
  await context.secrets.delete(ACCOUNT_SECRET_KEY);
}

function workspaceBindingKey(workspaceRoot) {
  return crypto.createHash('sha256').update(String(workspaceRoot || '')).digest('hex').slice(0, 16);
}

async function loadWorkspaceBindings(context) {
  try {
    const raw = context.globalState.get(WORKSPACE_BINDINGS_KEY);
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  } catch {
    return {};
  }
}

async function saveWorkspaceBindings(context, bindings) {
  await context.globalState.update(WORKSPACE_BINDINGS_KEY, bindings);
}

async function bindWorkspaceToAccount(context, workspaceRoot, username) {
  if (!workspaceRoot || !username) {
    return null;
  }

  const bindings = await loadWorkspaceBindings(context);
  const key = workspaceBindingKey(workspaceRoot);
  const next = {
    username,
    linkedAt: new Date().toISOString(),
  };

  bindings[key] = next;
  await saveWorkspaceBindings(context, bindings);
  return next;
}

async function getWorkspaceBinding(context, workspaceRoot) {
  if (!workspaceRoot) {
    return null;
  }

  const bindings = await loadWorkspaceBindings(context);
  return bindings[workspaceBindingKey(workspaceRoot)] ?? null;
}

function resolveAgentEntry(context, workspaceRoot) {
  const config = vscode.workspace.getConfiguration('sentinela');
  const configured = String(config.get('agentPath') || '').trim();
  const candidates = buildAgentSearchRoots(context, workspaceRoot, configured);

  for (const candidate of candidates) {
    const resolved = findAgentEntryInFolder(candidate);
    if (resolved) {
      return resolved;
    }
  }

  return null;
}

function findAgentEntryInFolder(folder) {
  const directEntry = path.join(folder, 'src', 'index.js');
  if (fs.existsSync(directEntry)) {
    return { agentRoot: folder, entry: directEntry };
  }

  const nestedCandidates = [
    path.join(folder, 'sentinela-agent-node'),
    path.join(folder, 'sentinela-agent-node-main'),
  ];

  for (const candidate of nestedCandidates) {
    const nestedEntry = path.join(candidate, 'src', 'index.js');
    if (fs.existsSync(nestedEntry)) {
      return { agentRoot: candidate, entry: nestedEntry };
    }
  }

  return null;
}

async function rememberAgentPath(agentRoot) {
  await vscode.workspace.getConfiguration('sentinela').update(
    'agentPath',
    agentRoot,
    vscode.ConfigurationTarget.Global,
  );
}

async function promptAgentRoot(context) {
  const selection = await vscode.window.showOpenDialog({
    canSelectFiles: false,
    canSelectFolders: true,
    canSelectMany: false,
    openLabel: 'Selecionar pasta do agent',
    title: 'Selecione a pasta sentinela-agent-node',
    defaultUri: vscode.Uri.file(path.resolve(context.extensionPath, '..')),
  });

  if (!selection || selection.length === 0) {
    return null;
  }

  const selectedRoot = selection[0].fsPath;
  const resolved = findAgentEntryInFolder(selectedRoot);
  if (!resolved) {
    vscode.window.showErrorMessage('A pasta selecionada nao contem sentinela-agent-node/src/index.js.');
    return null;
  }

  await rememberAgentPath(resolved.agentRoot);
  appendLine(`[Sentinela] Pasta do agent definida: ${resolved.agentRoot}`);
  return resolved;
}

async function promptSignIn(context) {
  const apiBaseUrl = await resolveApiBaseUrl();
  const username = await vscode.window.showInputBox({
    prompt: 'Sentinela username',
    placeHolder: 'seu.usuario@ucsal.edu.br',
    ignoreFocusOut: true,
  });
  if (!username) return null;

  const password = await vscode.window.showInputBox({
    prompt: 'Sentinela password',
    password: true,
    ignoreFocusOut: true,
  });
  if (!password) return null;

  const response = await fetch(`${apiBaseUrl}/auth/login`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ username, password }),
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || data.error || `HTTP ${response.status}`);
  }

  const account = {
    username: data.username ?? username,
    accessToken: data.accessToken ?? data.access_token ?? '',
    refreshToken: data.refreshToken ?? data.refresh_token ?? '',
    expiresAt: data.expiresAt ?? new Date(Date.now() + 15 * 60 * 1000).toISOString(),
  };
  await saveAccount(context, account);
  const workspaceRoot = getWorkspaceRoot();
  await bindWorkspaceToAccount(context, workspaceRoot, account.username);
  return account;
}

async function buildAgentEnv(workspaceRoot, account) {
  const config = vscode.workspace.getConfiguration('sentinela')
  const apiBaseUrl = await resolveApiBaseUrl()
  const environment = String(config.get('environment') || 'DEVELOPMENT')
  const bufferMaxSize = Number(config.get('bufferMaxSize') || 500)
  const logLevel = String(config.get('logLevel') || 'info')

  return {
    ...process.env,
    API_BASE_URL: apiBaseUrl,
    WATCH_PATHS: workspaceRoot,
    ENVIRONMENT: environment,
    BUFFER_MAX_SIZE: String(bufferMaxSize),
    LOG_LEVEL: logLevel,
    OWNER_USERNAME: account?.username || '',
    OWNER_ACCESS_TOKEN: account?.accessToken || '',
  }
}

async function startAgent(context) {
  const workspaceRoot = getWorkspaceRoot();
  if (!workspaceRoot) {
    vscode.window.showWarningMessage('Abra uma pasta/workspace antes de iniciar o Sentinela.');
    return;
  }

  if (agentProcess) {
    if (currentWorkspaceRoot && path.resolve(currentWorkspaceRoot) !== path.resolve(workspaceRoot)) {
      appendLine(`[Sentinela] Workspace mudou de ${currentWorkspaceRoot} para ${workspaceRoot}. Reiniciando agent...`);
      await restartAgent(context);
      return;
    }
    vscode.window.showInformationMessage('O agent Sentinela ja esta em execucao.');
    return;
  }

  const resolved = resolveAgentEntry(context, workspaceRoot);
  if (!resolved) {
    const configured = String(vscode.workspace.getConfiguration('sentinela').get('agentPath') || '').trim();
    appendLine('[Sentinela] Agent nao encontrado automaticamente.');
    appendLine(`[Sentinela] Workspace alvo: ${workspaceRoot}`);
    appendLine(`[Sentinela] Roteamento de busca:\n${describeAgentSearch(context, workspaceRoot, configured)}`);
    const manual = await promptAgentRoot(context);
    if (!manual) {
      vscode.window.showErrorMessage('Nao encontrei sentinela-agent-node. Verifique a pasta do projeto ou selecione a pasta do agent.');
      appendLine('[Sentinela] Agent nao encontrado.');
      return;
    }
    return startAgentWithResolved(context, workspaceRoot, manual);
  }
  return startAgentWithResolved(context, workspaceRoot, resolved);
}

async function startAgentWithResolved(context, workspaceRoot, resolved) {
  const nodeBinary = String(vscode.workspace.getConfiguration('sentinela').get('nodePath') || 'node');
  let account = await loadAccount(context);
  if (!account) {
    const choice = await vscode.window.showWarningMessage(
      'O agent Sentinela so inicia com uma conta autenticada. Deseja entrar agora?',
      { modal: true },
      'Entrar',
      'Cancelar',
    );
    if (choice !== 'Entrar') {
      appendLine('[Sentinela] Inicio cancelado: nenhuma conta autenticada.');
      return;
    }

    account = await promptSignIn(context);
  }

  if (!account?.accessToken || !account?.username) {
    appendLine('[Sentinela] Inicio cancelado: conta invalida ou incompleta.');
    return;
  }

  await bindWorkspaceToAccount(context, workspaceRoot, account.username);
  const workspaceBinding = await getWorkspaceBinding(context, workspaceRoot);
  if (workspaceBinding?.username && workspaceBinding.username !== account.username) {
    appendLine(`[Sentinela] Workspace rebatido para ${account.username} (antes: ${workspaceBinding.username}).`);
  }

  const env = await buildAgentEnv(workspaceRoot, account);

  appendLine(`[Sentinela] Iniciando agent para workspace: ${workspaceRoot}`);
  if (account?.username) {
    appendLine(`[Sentinela] Conta vinculada: ${account.username}`);
  }
  appendLine(`[Sentinela] Agent root: ${resolved.agentRoot}`);
  currentWorkspaceRoot = workspaceRoot;
  setRunningState('$(shield) Sentinela: starting', 'Iniciando agent local');

  agentProcess = cp.spawn(nodeBinary, [resolved.entry], {
    cwd: resolved.agentRoot,
    env,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  agentProcess.stdout.on('data', chunk => appendLine(chunk.toString().trimEnd()));
  agentProcess.stderr.on('data', chunk => appendLine(chunk.toString().trimEnd()));

  agentProcess.on('error', err => {
    appendLine(`[Sentinela] Erro ao iniciar agent: ${err.message}`);
    setRunningState('$(error) Sentinela: failed', 'Falha ao iniciar o agent');
    agentProcess = null;
  });

  agentProcess.on('exit', (code, signal) => {
    appendLine(`[Sentinela] Agent finalizado com codigo=${code} signal=${signal || 'none'}`);
    setRunningState('$(circle-slash) Sentinela: stopped', 'Agent parado');
    agentProcess = null;
    currentWorkspaceRoot = null;
  });

  setRunningState('$(radio-tower) Sentinela: running', 'Agent monitorando o workspace aberto');
}

async function stopAgent() {
  if (!agentProcess) {
    vscode.window.showInformationMessage('O agent Sentinela nao esta em execucao.');
    return;
  }

  const pid = agentProcess.pid;
  appendLine(`[Sentinela] Encerrando agent PID ${pid}...`);
  agentProcess.kill();
  agentProcess = null;
  currentWorkspaceRoot = null;
  setRunningState('$(circle-slash) Sentinela: stopped', 'Agent parado');
}

async function restartAgent(context) {
  await stopAgent();
  await startAgent(context);
}

async function openDashboard() {
  await vscode.env.openExternal(vscode.Uri.parse('http://127.0.0.1:5173'));
}

async function signIn(context) {
  try {
    const account = await promptSignIn(context);
    if (!account) {
      return;
    }
    appendLine(`[Sentinela] Conta vinculada: ${account.username}`);
    vscode.window.showInformationMessage(`Conta Sentinela vinculada: ${account.username}`);
  } catch (err) {
    appendLine(`[Sentinela] Falha no login: ${err.message}`);
    vscode.window.showErrorMessage(`Nao foi possivel vincular a conta: ${err.message}`);
  }
}

async function signOut(context) {
  if (agentProcess) {
    await stopAgent();
  }
  await clearAccount(context);
  appendLine('[Sentinela] Conta desvinculada do VS Code.');
  vscode.window.showInformationMessage('Conta Sentinela removida do VS Code.');
}

async function showStatus() {
  const workspaceRoot = getWorkspaceRoot() || 'nenhum workspace aberto';
  const state = agentProcess ? `running (PID ${agentProcess.pid})` : 'stopped';
  vscode.window.showInformationMessage(`Sentinela: ${state} | workspace: ${workspaceRoot}`);
}

function activate(context) {
  ensureOutputChannel();
  ensureStatusBar();

  const autoStart = Boolean(vscode.workspace.getConfiguration('sentinela').get('autoStart', true));

  const startCmd = vscode.commands.registerCommand('sentinela.startAgent', () => startAgent(context));
  const stopCmd = vscode.commands.registerCommand('sentinela.stopAgent', stopAgent);
  const restartCmd = vscode.commands.registerCommand('sentinela.restartAgent', () => restartAgent(context));
  const openDashboardCmd = vscode.commands.registerCommand('sentinela.openDashboard', openDashboard);
  const showStatusCmd = vscode.commands.registerCommand('sentinela.showStatus', showStatus);
  const configureAgentFolderCmd = vscode.commands.registerCommand('sentinela.configureAgentFolder', async () => {
    const resolved = await promptAgentRoot(context);
    if (resolved) {
      vscode.window.showInformationMessage(`Pasta do agent configurada: ${resolved.agentRoot}`);
    }
  });
  const signInCmd = vscode.commands.registerCommand('sentinela.signIn', () => signIn(context));
  const signOutCmd = vscode.commands.registerCommand('sentinela.signOut', () => signOut(context));

  context.subscriptions.push(startCmd, stopCmd, restartCmd, openDashboardCmd, showStatusCmd, configureAgentFolderCmd, signInCmd, signOutCmd);
  context.subscriptions.push(outputChannel, statusBar);

  const workspaceChange = vscode.workspace.onDidChangeWorkspaceFolders(() => {
    if (agentProcess) {
      restartAgent(context);
    }
  });
  const activeEditorChange = vscode.window.onDidChangeActiveTextEditor(() => {
    if (agentProcess) {
      startAgent(context);
    }
  });

  context.subscriptions.push(workspaceChange, activeEditorChange);

  if (autoStart) {
    startAgent(context);
  } else {
    setRunningState('$(shield) Sentinela: idle', 'Sentinela aguardando comando');
  }
}

function deactivate() {
  if (agentProcess) {
    agentProcess.kill();
    agentProcess = null;
  }
  currentWorkspaceRoot = null;

  if (statusBar) {
    statusBar.dispose();
    statusBar = null;
  }

  if (outputChannel) {
    outputChannel.dispose();
    outputChannel = null;
  }
}

module.exports = {
  activate,
  deactivate,
};

# Sentinela DevSecOps - Extensao VS Code

A extensao do VS Code e a porta de entrada do agent. Ela identifica o workspace aberto, inicia o monitoramento e permite login, logout e acesso ao dashboard local.

## O que ela faz

- detecta o workspace ativo
- inicia e reinicia o agent
- permite `Sign In` e `Sign Out`
- abre o dashboard local
- mostra status do monitoramento
- permite configurar a pasta do agent manualmente como fallback

## Comandos

- `Sentinela: Start Agent`
- `Sentinela: Stop Agent`
- `Sentinela: Restart Agent`
- `Sentinela: Open Dashboard`
- `Sentinela: Show Status`
- `Sentinela: Configure Agent Folder`
- `Sentinela: Sign In`
- `Sentinela: Sign Out`

## Configuracoes

No `settings.json` do VS Code:

- `sentinela.autoStart`
- `sentinela.apiBaseUrl`
- `sentinela.nodePath`
- `sentinela.agentPath`
- `sentinela.environment`
- `sentinela.logLevel`
- `sentinela.bufferMaxSize`

## Como usar

1. Abra o projeto no VS Code.
2. Rode `Sentinela: Sign In`.
3. Rode `Sentinela: Start Agent`.
4. Se necessario, use `Sentinela: Configure Agent Folder`.
5. Abra o dashboard no navegador local.

## Estrutura principal

```text
sentinela-vscode-extension/
├── extension.js
├── package.json
├── README.md
└── .vscodeignore
```

## Observacoes

- A extensao foi ajustada para acompanhar a troca de workspace.
- O comando `Configure Agent Folder` e apenas um fallback.
- Em uso normal, o workspace aberto deve ser reconhecido automaticamente.


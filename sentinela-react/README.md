# Sentinela DevSecOps - Frontend React

O frontend e o painel operacional do Sentinela. Ele consome a API local, mostra alertas, agentes, regras, auditoria e permite navegar entre os dados do workspace e do usuario autenticado.

## Stack

- React 18
- Vite 5
- JavaScript com JSX
- estilo inline centralizado em `src/App.jsx`

## Como rodar

```powershell
cd sentinela-react
npm install
npm run dev
```

O front sobe em `http://127.0.0.1:5173`.

## Build

```powershell
npm run build
```

## O que o front faz

- autentica usuario
- mostra dashboard com KPIs, graficos e top regras
- lista alertas com busca e filtros
- lista agentes e seus estados
- mostra audit log
- consome SSE e polling para atualizar a tela
- abre o SSE com ticket curto gerado pelo backend, sem expor token na URL

## Fluxo de dados

1. O usuario faz login.
2. O front salva a sessao em `sessionStorage`.
3. A API e consultada para carregar alerts, agents, rules e audit logs.
4. O dashboard e a tabela sao montados com esses dados.
5. Eventos novos chegam via SSE ou refresh manual.

## Estrutura principal

```text
sentinela-react/
├── src/
│   ├── App.jsx
│   ├── main.jsx
│   └── services/api.js
├── scripts/
│   ├── dev-server.mjs
│   ├── build.mjs
│   └── preview.mjs
├── package.json
└── README.md
```

## Componentes de tela

- `AuthPage` - login e cadastro
- `Topbar` - atualizar, scan manual, trocar conta
- `Sidebar` - navegacao
- `PageDashboard` - resumo do projeto
- `PageAlerts` - tabela filtravel de alertas
- `PageAgents` - lista de agentes
- `PageRules` - regras regex
- `PageAudit` - auditoria

## Pontos de integracao com a API

O arquivo `src/services/api.js` centraliza:

- login e cadastro
- refresh de sessao
- leitura de alerts, agents, rules, audit e backups
- atualizacao de alertas
- registro de agents

## Observacoes

- O front foi ajustado para nao depender de mock em runtime.
- O layout usa scroll horizontal quando necessario para nao cortar colunas.
- A lista exibida segue a sessao atual do usuario.

# Sentinela DevSecOps - Agent Node.js

O agent e a camada responsavel por observar arquivos do workspace, detectar segredos e enviar os alertas para o backend Java.

## Stack

- Node.js 18+
- ESM
- Chokidar para observacao de arquivos
- Axios para comunicacao com a API

## Como rodar

```powershell
cd sentinela-agent-node
npm install
npm start
```

## O que ele faz

- monitora o workspace definido pela extensao ou pelo `WATCH_PATHS`
- identifica segredos por regex
- mascara o valor antes do envio
- registra o agent no backend
- envia alertas, backups e metadados do arquivo
- guarda estado local para retomar sessao quando necessario
- monitora RAM real do processo e do sistema com watchdog

## Estrutura principal

```text
sentinela-agent-node/
├── src/
│   ├── index.js
│   ├── scanner/
│   ├── rules/
│   ├── masking/
│   ├── crypto/
│   ├── transport/
│   ├── buffer/
│   ├── remediation/
│   └── config/
├── package.json
├── .env.example
└── README.md
```

## Modulos principais

- `src/index.js` - bootstrap do agent e watcher
- `src/scanner/index.js` - leitura e varredura dos arquivos
- `src/rules/index.js` - regras regex de deteccao
- `src/masking/index.js` - mascaramento de segredos
- `src/crypto/index.js` - cifragem e assinatura do payload
- `src/transport/index.js` - registro e envio ao backend
- `src/buffer/index.js` - fila de reenvio em falhas
- `src/remediation/index.js` - rotina de backup e remediacao

## Variaveis de ambiente principais

- `API_BASE_URL` - URL da API Java
- `WATCH_PATHS` - pasta monitorada
- `OWNER_USERNAME` - usuario dono do workspace
- `OWNER_ACCESS_TOKEN` - token do dono usado no registro
- `AGENT_ID` - id do agent salvo apos registro
- `AGENT_TOKEN` - token do agent salvo apos registro
- `HMAC_SECRET` - segredo de integridade
- `SERVER_PUBLIC_KEY` - chave publica para cifragem

## Watchdog de memoria

O watchdog coleta periodicamente:

- RSS do processo Node.js
- heap usado e heap total
- memoria total do sistema
- memoria livre e memoria usada

Variaveis uteis:

- `WATCHDOG_ENABLED=true|false`
- `WATCHDOG_INTERVAL_MS=30000`
- `WATCHDOG_COOLDOWN_MS=300000`
- `WATCHDOG_SYSTEM_WARN_PERCENT=70`
- `WATCHDOG_SYSTEM_HIGH_PERCENT=80`
- `WATCHDOG_SYSTEM_CRITICAL_PERCENT=90`
- `WATCHDOG_PROCESS_WARN_MB=250`
- `WATCHDOG_PROCESS_HIGH_MB=400`
- `WATCHDOG_PROCESS_CRITICAL_MB=600`

Para um teste rapido em apresentacao, reduza os limites no `.env` do agent, por exemplo:

```env
WATCHDOG_INTERVAL_MS=5000
WATCHDOG_SYSTEM_WARN_PERCENT=10
WATCHDOG_SYSTEM_HIGH_PERCENT=15
WATCHDOG_SYSTEM_CRITICAL_PERCENT=20
WATCHDOG_PROCESS_WARN_MB=50
WATCHDOG_PROCESS_HIGH_MB=80
WATCHDOG_PROCESS_CRITICAL_MB=120
```

## Fluxo de funcionamento

1. A extensao inicia o agent.
2. O agent registra o workspace no backend.
3. O watcher escaneia o projeto.
4. Um segredo encontrado e mascarado.
5. O alerta e enviado ao backend.
6. Se houver falha de rede, o buffer tenta reenviar.

## Regras de deteccao

O agent identifica, entre outros:

- AWS Access Key
- AWS Secret Key
- GitHub Token
- API Key generica
- Private Key PEM
- senhas em URL
- secrets em `.env`
- Slack token

## Observacoes

- O agent nao deve monitorar o proprio repositorio Sentinela em producao.
- O workspace correto e definido pela extensao ou pelo `WATCH_PATHS`.
- O backend armazena o historico completo.
- Para testar o watchdog real de RAM, use limites baixos no `.env` e abra a extensao com a conta autenticada.

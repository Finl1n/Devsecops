# Sentinela DevSecOps

Sentinela e uma plataforma DevSecOps para detectar segredos expostos em projetos, registrar alertas em um backend central e exibir tudo em um dashboard local. O sistema foi dividido em quatro partes principais:

- `sentinela-vscode-extension` - extensao que inicia o agent no workspace aberto
- `sentinela-agent-node` - agent Node.js que monitora arquivos e envia alertas
- `sentinela-server-Java` - backend Java que autentica, recebe e persiste os dados
- `sentinela-react` - frontend React que exibe alertas, agentes, regras e auditoria

## O que o projeto resolve

O fluxo principal e este:

1. O usuario abre um projeto no VS Code.
2. A extensao identifica o workspace ativo.
3. O agent passa a monitorar essa pasta.
4. Quando um segredo ou padrao sensivel aparece, o agent mascara o valor e envia o alerta.
5. O backend salva o alerta, o backup e o contexto do workspace.
6. O frontend consulta a API e mostra os dados da conta logada.

## Arquitetura geral

```mermaid
flowchart LR
  subgraph IDE["VS Code"]
    EXT["Extensao Sentinela"]
    WS["Workspace aberto"]
    EXT -->|inicia/gerencia| AGENT
    WS -->|pasta monitorada| EXT
  end

  subgraph Local["Camada local"]
    AGENT["Agent Node.js"]
    FE["Frontend React"]
  end

  subgraph API["Backend"]
    BE["API Java / Spring Boot"]
    DATA["Persistencia JSON local"]
  end

  EXT --> AGENT
  AGENT -->|alerta mascarado| BE
  FE -->|REST + SSE| BE
  BE --> DATA
  BE --> FE
```

## Requisitos

- Node.js 18 ou superior
- Java 17
- Maven 3.9.x ou o Maven local incluido
- VS Code para usar a extensao

## Como iniciar

Suba os servicos nesta ordem:

### 1. Backend Java

```powershell
cd sentinela-server-Java
mvn spring-boot:run
```

O backend responde em `http://127.0.0.1:8080`.

### 2. Agent Node.js

```powershell
cd sentinela-agent-node
npm install
npm start
```

O agent deve apontar para a pasta do projeto que voce quer monitorar. Se a extensao estiver instalada, ela pode iniciar o agent automaticamente a partir do workspace aberto no VS Code.

### 3. Frontend React

```powershell
cd sentinela-react
npm install
npm run dev
```

O front sobe em `http://127.0.0.1:5173`.

### 4. Extensao VS Code

1. Instale a extensao Sentinela.
2. Abra o projeto que sera monitorado.
3. Rode `Sentinela: Sign In`.
4. Rode `Sentinela: Start Agent`.

## Passo a passo completo

Se quiser subir tudo do zero, siga esta sequencia:

1. Abra um terminal na raiz do repositorio.
2. Inicie o backend Java.
3. Abra outro terminal e inicie o frontend React.
4. Abra um terceiro terminal e inicie o agent Node.js, se quiser roda-lo manualmente.
5. No VS Code, abra o projeto que sera monitorado.
6. Faca login na extensao com a mesma conta usada no front.
7. Inicie o agent pela extensao.
8. Salve um arquivo de teste com segredos falsos.
9. Atualize o dashboard no navegador e confira o novo alerta.

## Demo ao vivo em projeto novo

Use este fluxo quando quiser provar a solução em um workspace diferente do repositório do Sentinela:

1. Abra um projeto novo no VS Code.
2. Defina o `WATCH_PATHS` do agent para a pasta desse projeto, ou inicie pela extensao no workspace aberto.
3. Suba backend e frontend antes do agent.
4. Crie um arquivo de teste com segredos falsos usando os exemplos da pasta `sentinela-samples`.
5. Salve o arquivo e aguarde a detecção.
6. Confira o alerta mascarado no dashboard.
7. Resolva ou ignore o alerta para mostrar o fluxo completo.
8. Se quiser demonstrar remediação, confira o backup criado antes da substituicao.

## Escopo do monitoramento

- O agent monitora apenas o `WATCH_PATHS` informado ou o workspace aberto pela extensao.
- O backend agora exibe apenas dados do workspace ativo da conta.
- Alertas antigos de outros projetos continuam salvos para auditoria, mas nao aparecem na conta ativa quando o workspace atual esta vinculado.

## Como testar a extensao

Para outra pessoa validar o projeto sem depender do `.env`, use um arquivo comum do projeto, por exemplo `teste.js` ou `teste.ts`.

### Exemplo em JavaScript

```js
export const config = {
  apiKey: 'api_key_1234567890abcdef',
  secret: 'minha_senha_super_secreta',
  password: 'SenhaForte123!',
  githubToken: 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890',
  awsAccessKeyId: 'AKIA1234567890ABCDEF',
  slackToken: 'xoxb-1234567890-1234567890-1234567890-abcdef',
}

export function connect() {
  return {
    token: 'SENTINELA_TEST_TOKEN_123456',
    privateKey: '-----BEGIN PRIVATE KEY-----',
  }
}
```

### Exemplo em TypeScript

```ts
export const config = {
  apiKey: 'api_key_1234567890abcdef',
  secret: 'minha_senha_super_secreta',
  password: 'SenhaForte123!',
  githubToken: 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890',
  awsAccessKeyId: 'AKIA1234567890ABCDEF',
  slackToken: 'xoxb-1234567890-1234567890-1234567890-abcdef',
}

export function connect() {
  return {
    token: 'SENTINELA_TEST_TOKEN_123456',
    privateKey: '-----BEGIN PRIVATE KEY-----',
  }
}
```

### Exemplo de `.env`

```env
APP_NAME=sentinela-test
NODE_ENV=development

DATABASE_URL=postgresql://user:senha123@localhost:5432/sentinela
API_KEY=api_key_1234567890abcdef
SECRET=minha_senha_super_secreta
PASSWORD=SenhaForte123!
AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF
AWS_SECRET_ACCESS_KEY=abcdEFGHijklMNOPqrstUVWXyz0123456789ABCD
GITHUB_TOKEN=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890
SLACK_TOKEN=xoxb-1234567890-1234567890-1234567890-abcdef
```

### O que a pessoa deve fazer

1. Abrir a pasta do projeto no VS Code.
2. Criar um arquivo novo com um dos exemplos acima.
3. Salvar o arquivo dentro do workspace monitorado.
4. Aguardar alguns segundos.
5. Abrir o dashboard local.
6. Confirmar que o alerta apareceu na conta correta.

## Checklist rapido de validacao

Use este fluxo para confirmar que o sistema esta pronto para apresentacao:

1. `ping` do backend responde em `http://127.0.0.1:8080/api/v1/ping`.
2. O front abre em `http://127.0.0.1:5173`.
3. O login no front funciona.
4. A extensao faz login com a mesma conta.
5. O agent inicia no workspace correto.
6. Um arquivo de teste gera alerta.
7. O alerta aparece no dashboard e fica salvo no backend.

## O que cada modulo faz

### Extensao VS Code

- detecta o workspace ativo
- inicia e reinicia o agent
- permite login e logout
- abre o dashboard local
- mostra status do agent

### Agent Node.js

- varre arquivos do workspace
- identifica segredos por regex
- mascara os valores antes de enviar
- envia alertas, backups e metadados para o backend

### Backend Java

- autentica usuarios e agents
- recebe e armazena alertas
- associa dados ao usuario e workspace corretos
- publica eventos em tempo real via SSE
- emite ticket curto para abrir o SSE sem expor token de acesso na URL

### Frontend React

- mostra dashboard e alertas
- permite filtrar por projeto, severidade e status
- exibe os dados da conta logada
- atualiza em tempo real usando SSE com ticket curto e refresh de apoio

## Estrutura do repositorio

```text
.
├── sentinela-agent-node
├── sentinela-react
├── sentinela-server-Java
├── sentinela-vscode-extension
├── sentinela-playground
└── sentinela-samples
```

## Portas padrao

- Frontend: `5173`
- Backend: `8080`

## Documentacao separada

- [Frontend React](./sentinela-react/README.md)
- [Agent Node.js](./sentinela-agent-node/README.md)
- [Backend Java](./sentinela-server-Java/README.md)
- [Extensao VS Code](./sentinela-vscode-extension/README.md)

## Observacoes para entrega

- O historico fica salvo no backend.
- O front pode exibir ou esconder dados conforme a sessao.
- Os arquivos temporarios, logs e caches locais nao devem ser enviados ao GitHub.

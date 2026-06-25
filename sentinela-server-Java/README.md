# Sentinela DevSecOps - Backend Java

O backend e a fonte de verdade para usuarios, agents, alertas, backups e auditoria.

## Stack

- Java 17
- Spring Boot 3.3.x
- API REST
- SSE para eventos em tempo real

## Como rodar

```powershell
cd sentinela-server-Java
..\apache-maven-3.9.9\bin\mvn.cmd spring-boot:run
```

Ou rode o JAR:

```powershell
java -jar target\sentinela-server-java-1.0.0.jar
```

## Portas e endpoints

### Saude

- `GET /api/v1/ping`

### Autenticacao

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`
- `GET /api/v1/auth/me`
- `POST /api/v1/auth/token`

### Alertas

- `GET /api/v1/alerts`
- `POST /api/v1/alerts`
- `PUT /api/v1/alerts/{id}`
- `POST /api/v1/alerts/{id}/backup`
- `GET /api/v1/stream/alerts`

### Agents

- `POST /api/v1/agents/register`
- `GET /api/v1/agents`
- `GET /api/v1/agents/{id}/status`

### Dados auxiliares

- `GET /api/v1/dashboard/summary`
- `GET /api/v1/rules`
- `GET /api/v1/audit/logs`
- `GET /api/v1/server/public-key`
- `POST /api/v1/stream/alerts/ticket`
- `GET /api/v1/users/me/backups`
- `PUT /api/v1/users/me/backups`

Observacoes:

- `GET /api/v1/server/public-key` expõe apenas a chave publica do backend, nao o segredo HMAC.
- `POST /api/v1/stream/alerts/ticket` emite um ticket curto para abrir o SSE sem mandar o token de acesso na URL.

## Persistencia local

Os dados do backend ficam em JSON local dentro de `sentinela-server-Java/data`:

- `alerts.json`
- `backups.json`
- `users.json`
- `workspaces.json`

## Papel no sistema

1. Recebe o alerta do agent.
2. Valida autenticacao e workspace.
3. Persiste alerta e backup.
4. Associa o dado ao usuario correto.
5. Expõe os dados para o frontend.

## Estrutura principal

```text
sentinela-server-Java/
├── src/main/java/com/sentinela/api
├── src/main/resources
├── data
├── pom.xml
└── README.md
```

## O que foi implementado

- registro e login de usuarios
- registro e autenticao de agents
- ingestao de alertas
- atualizacao de status de alertas
- backups por usuario
- stream de eventos para refresh em tempo real

## Observacoes

- O historico antigo continua salvo para auditoria.
- O frontend decide o que exibir na tela da sessao atual.
- O backend nao depende de banco externo para esta versao local.

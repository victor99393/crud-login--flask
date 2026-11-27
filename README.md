# FitnessFY - CRUD de Login e Autenticação (Atividade 05)

## Como rodar

```bash
pip install -r requirements.txt
python app.py
```

Abra http://127.0.0.1:5000

Na primeira execução o app cria sozinho:

- `data/database.json` (se não existir; contém um administrador padrão)
- `.env` com uma `SECRET_KEY` forte de 64 caracteres (veja `.env.example`)

**Administrador padrão:** `admin@fitnessfy.com` / `Admin@123`
(para outra senha, defina `ADMIN_SENHA` no `.env` antes de apagar/recriar o banco).

## Requisitos do enunciado e onde estão

| Requisito | Onde |
|---|---|
| Persistência em `data/database.json`, criado se não existir | `app.py`: `carregar_usuarios`, `garantir_admin` |
| Campos `id, nome, email, senha_hash, foto_perfil, data_cadastro, funcao, excluido` | `app.py`: `novo_registro` |
| `data_cadastro` gerada pelo servidor e nunca editada | `agora()`; as rotas de edição não a tocam |
| `foto_perfil` em `static/uploads/` ou avatar padrão | `ler_foto` / `gravar_foto`; `static/images/default_avatar.png` |
| Gravação com `encoding="utf-8"`, `ensure_ascii=False`, `indent=4` | `salvar_usuarios` |
| Login: usuário/e-mail + senha | `templates/login.html` |
| Botão de olho | `static/js/login.js` |
| Caps Lock (`keydown`, `keyup`, `focus`, e mouse) antes da 1ª tecla | `static/js/login.js` |
| Sucesso → `/`; erro amigável mantendo o e-mail | `static/js/login.js` + rota `/login` |
| Cadastro: nome, e-mail, senha (olho), confirmar senha, função (padrão comum), foto | `templates/register.html` |
| Perfil sem expor `senha_hash` | `templates/profile.html` + rota `/profile` |
| Edição: nome, e-mail, senha (novo hash), foto; excluir a própria conta | `templates/editar_usuario.html` |
| Exclusão lógica (`excluido: true`), `session.clear()`, login bloqueado | rota `/profile/excluir` e `/login` |
| Painel admin: listar (ativo/excluído, função), estatísticas, criar, editar, reativar, excluir | `templates/admin_dashboard.html` e `/admin/...` |
| `app.secret_key` forte vinda do `.env` | `obter_secret_key` |
| Sessão só com `user_id`, `email` e `funcao` | rota `/login` |
| `pbkdf2:sha256` no cadastro/edição; `check_password_hash` no login | `gerar_hash_senha` e rota `/login` |
| `@login_required` → 401 | `app.py` |
| `@admin_required` → 403 para comum | `app.py` |

## Observações

- **Função no cadastro:** o campo existe, mas um visitante só consegue criar contas `comum`
  (se qualquer um pudesse escolher `admin`, qualquer um viraria administrador).
  Administradores são criados no painel admin (`+ Novo Usuário`).
- **Extras do projeto:** calculadora de IMC (`/imc`, salva peso/altura/IMC no perfil),
  calculadora matemática e a página `/sessao` (conceitos de sessão, cookies e assinatura).
- Se existir um `database/users.json` de uma versão antiga, ele é migrado sozinho para
  `data/database.json` (senhas em texto puro viram hash).

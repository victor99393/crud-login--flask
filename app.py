"""
FitnessFY - Atividade 05: CRUD de Login e Autenticação (Flask)

  * Persistência em data/database.json (criado automaticamente)
  * Senha com hash pbkdf2:sha256 (werkzeug.security)
  * Sessão nativa do Flask com APENAS user_id, email e funcao
  * Cookie de sessão assinado por SECRET_KEY forte, vinda do .env
  * @login_required (401) e @admin_required (403)
  * CRUD de usuários com exclusão lógica (campo "excluido")
  * Página didática sobre sessões em /sessao
"""

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    send_from_directory,
    session,
    flash,
    get_flashed_messages,
    jsonify,
    g
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from functools import wraps
from datetime import datetime, timedelta
import base64
import glob
import json
import os
import re
import secrets
import threading
import uuid
import zlib


# ============================================================
# CONFIGURAÇÕES
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

STATIC_DIR = os.path.join(BASE_DIR, "static")

UPLOAD_DIR = os.path.join(STATIC_DIR, "uploads")

DATA_DIR = os.path.join(BASE_DIR, "data")

DB_FILE = os.path.join(DATA_DIR, "database.json")

# Formato antigo (versões anteriores do projeto): migrado sozinho.
LEGACY_DB_FILE = os.path.join(BASE_DIR, "database", "users.json")

ENV_FILE = os.path.join(BASE_DIR, ".env")

AVATAR_PADRAO = "static/images/default_avatar.png"

METODO_HASH = "pbkdf2:sha256"

FUNCOES = ("comum", "admin")

ORDEM_CAMPOS = (
    "id", "nome", "email", "senha_hash", "foto_perfil",
    "data_cadastro", "funcao", "excluido"
)

MAX_FOTO_BYTES = 2 * 1024 * 1024

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SENHA_MINIMA = 6

_trava = threading.RLock()


def agora():
    """Formato exigido para data_cadastro."""

    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------
# .env e SECRET_KEY
# ------------------------------------------------------------

def carregar_env():
    """
    Lê o arquivo .env (CHAVE=valor) e coloca as variáveis em os.environ.
    Variáveis que já existem no ambiente têm prioridade.
    """

    valores = {}

    if os.path.exists(ENV_FILE):

        with open(ENV_FILE, "r", encoding="utf-8") as arquivo:

            for linha in arquivo:

                linha = linha.strip()

                if not linha or linha.startswith("#") or "=" not in linha:

                    continue

                chave, valor = linha.split("=", 1)

                valores[chave.strip()] = valor.strip().strip('"').strip("'")

    for chave, valor in valores.items():

        os.environ.setdefault(chave, valor)


def obter_secret_key():
    """
    SECRET_KEY forte vinda do .env.

    Se ainda não existir (ou for fraca), gera 64 caracteres aleatórios
    com secrets.token_hex(32) e grava no .env. O .env fica fora do Git.
    """

    carregar_env()

    chave = os.environ.get("SECRET_KEY", "")

    if len(chave) >= 32:

        return chave

    chave = secrets.token_hex(32)

    existente = ""

    if os.path.exists(ENV_FILE):

        with open(ENV_FILE, "r", encoding="utf-8") as arquivo:

            # remove uma linha SECRET_KEY antiga (vazia ou fraca)
            existente = "".join(
                linha for linha in arquivo
                if not linha.strip().startswith("SECRET_KEY")
            )

    if existente and not existente.endswith("\n"):

        existente += "\n"

    with open(ENV_FILE, "w", encoding="utf-8") as arquivo:

        arquivo.write(existente + f"SECRET_KEY={chave}\n")

    os.environ["SECRET_KEY"] = chave

    return chave


app = Flask(
    __name__,
    static_folder=None
)

# Assina o cookie de sessão (HMAC). Se alguém alterar user_id ou
# funcao no navegador, a assinatura deixa de bater e a sessão é
# descartada pelo Flask.
app.secret_key = obter_secret_key()

app.permanent_session_lifetime = timedelta(days=7)

app.config["SESSION_COOKIE_HTTPONLY"] = True

app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024

PREFIXO_DEMO = "demo_"

MAX_CHAVES_DEMO = 8


# ============================================================
# ARQUIVOS STATIC
# ============================================================

@app.route("/static/<path:filename>")
def static(filename):

    caminho = os.path.join(STATIC_DIR, filename)

    if os.path.isfile(caminho):

        return send_from_directory(STATIC_DIR, filename)

    if filename.startswith("images/"):

        nome_arquivo = os.path.basename(filename)

        pasta_devs = os.path.join(STATIC_DIR, "images", "devs")

        if os.path.isfile(os.path.join(pasta_devs, nome_arquivo)):

            return send_from_directory(pasta_devs, nome_arquivo)

    return "Arquivo não encontrado.", 404


# ============================================================
# CÁLCULOS (IMC, GORDURA CORPORAL)
# ============================================================

def calcular_imc(peso, altura):

    if altura <= 0:

        return None

    return peso / (altura ** 2)


def classificar_imc(imc):

    if imc < 18.5:

        return "Magreza"

    elif imc < 25:

        return "Normal"

    elif imc < 30:

        return "Sobrepeso"

    return "Obesidade"


def calcular_peso_ideal(altura):

    return 18.5 * (altura ** 2), 24.9 * (altura ** 2)


def calcular_gordura(imc, idade, sexo):
    """Estimativa de Deurenberg."""

    if sexo == "masculino":

        return (1.20 * imc) + (0.23 * idade) - 16.2

    if sexo == "feminino":

        return (1.20 * imc) + (0.23 * idade) - 5.4

    return None


def classificar_gordura(gordura, sexo):

    if gordura is None:

        return None

    if sexo == "masculino":

        if gordura < 6:
            return "Essencial"
        elif gordura < 14:
            return "Atlético"
        elif gordura < 18:
            return "Fitness"
        elif gordura < 25:
            return "Aceitável"
        return "Obesidade"

    if sexo == "feminino":

        if gordura < 14:
            return "Essencial"
        elif gordura < 21:
            return "Atlético"
        elif gordura < 25:
            return "Fitness"
        elif gordura < 32:
            return "Aceitável"
        return "Obesidade"

    return None


def obter_recomendacao(classificacao):

    recomendacoes = {
        "Magreza":
            "Acompanhe seus indicadores e procure orientação "
            "profissional para interpretar seus resultados.",
        "Normal":
            "Continue acompanhando seus indicadores e "
            "mantendo hábitos saudáveis.",
        "Sobrepeso":
            "Acompanhe seus indicadores e considere buscar "
            "orientação profissional para avaliar seus resultados.",
        "Obesidade":
            "Considere buscar orientação de um profissional de "
            "saúde para uma avaliação individualizada."
    }

    return recomendacoes.get(classificacao)


def montar_resultado_imc(peso, altura, idade=None, sexo=None):
    """Reúne tudo o que a página de IMC precisa exibir."""

    imc = calcular_imc(peso, altura)

    classificacao = classificar_imc(imc)

    peso_min, peso_max = calcular_peso_ideal(altura)

    marcador = max(2, min(98, ((imc - 10) / 30) * 100))

    gordura = None

    gordura_classificacao = None

    if idade and idade > 0 and sexo in ("masculino", "feminino"):

        gordura = calcular_gordura(imc, idade, sexo)

        gordura_classificacao = classificar_gordura(gordura, sexo)

    return {
        "imc": round(imc, 2),
        "classificacao": classificacao,
        "peso_min": round(peso_min, 1),
        "peso_max": round(peso_max, 1),
        "marcador": marcador,
        "gordura": round(gordura, 1) if gordura is not None else None,
        "gordura_classificacao": gordura_classificacao,
        "recomendacao": obter_recomendacao(classificacao)
    }


# ============================================================
# BANCO DE DADOS (data/database.json)
# ============================================================

def gerar_hash_senha(senha):
    """Hash pbkdf2:sha256 com salt aleatório (werkzeug.security)."""

    return generate_password_hash(senha, method=METODO_HASH)


# Gasta o mesmo tempo quando o e-mail não existe, para não dar
# para descobrir e-mails cadastrados pelo tempo de resposta.
HASH_FALSO = gerar_hash_senha(secrets.token_hex(8))


def senha_ja_tem_hash(valor):

    return isinstance(valor, str) and valor.startswith(
        ("pbkdf2:", "scrypt:")
    )


def proximo_id(usuarios):

    ids = [u["id"] for u in usuarios if isinstance(u.get("id"), int)]

    return max(ids, default=0) + 1


def novo_registro(
    user_id,
    nome,
    email,
    senha,
    funcao="comum",
    foto_perfil=AVATAR_PADRAO
):
    """Cria o dicionário de um usuário com todos os atributos exigidos."""

    return {
        "id": user_id,
        "nome": nome,
        "email": email,
        "senha_hash": gerar_hash_senha(senha),
        "foto_perfil": foto_perfil,
        # Gerada pelo servidor; somente leitura (nunca é editada).
        "data_cadastro": agora(),
        "funcao": funcao,
        "excluido": False,
        # Dados usados pela calculadora de IMC (preenchidos depois).
        "idade": None,
        "sexo": None,
        "peso": None,
        "altura": None,
        "imc": None
    }


def salvar_usuarios(usuarios):
    """Grava com utf-8, ensure_ascii=False e indent=4."""

    with _trava:

        os.makedirs(DATA_DIR, exist_ok=True)

        with open(DB_FILE, "w", encoding="utf-8") as arquivo:

            json.dump(usuarios, arquivo, ensure_ascii=False, indent=4)


def normalizar_usuarios(usuarios):
    """
    Completa campos que faltam e converte registros antigos:
    senha -> senha_hash, role -> funcao, ids de texto -> inteiros,
    senha em texto puro -> hash. Devolve True se algo mudou.
    """

    alterado = False

    for usuario in usuarios:

        if not isinstance(usuario.get("id"), int):

            usuario["id"] = proximo_id(usuarios)

            alterado = True

        if "senha" in usuario:

            antiga = usuario.pop("senha")

            usuario.setdefault(
                "senha_hash",
                antiga if senha_ja_tem_hash(antiga)
                else gerar_hash_senha(str(antiga))
            )

            alterado = True

        if not senha_ja_tem_hash(usuario.get("senha_hash")):

            usuario["senha_hash"] = gerar_hash_senha(
                str(usuario.get("senha_hash", ""))
            )

            alterado = True

        if "role" in usuario:

            usuario.setdefault("funcao", usuario.pop("role"))

            usuario.pop("role", None)

            alterado = True

        if usuario.get("funcao") not in FUNCOES:

            usuario["funcao"] = "comum"

            alterado = True

        for campo, padrao in (
            ("foto_perfil", AVATAR_PADRAO),
            ("data_cadastro", agora()),
            ("excluido", False),
            ("idade", None),
            ("sexo", None),
            ("peso", None),
            ("altura", None),
            ("imc", None)
        ):

            if campo not in usuario or (
                campo == "foto_perfil" and not usuario[campo]
            ):

                usuario[campo] = padrao

                alterado = True

        # Ordem dos campos igual à do enunciado.
        ordem = [c for c in ORDEM_CAMPOS if c in usuario]

        ordem += [c for c in usuario if c not in ORDEM_CAMPOS]

        if list(usuario.keys()) != ordem:

            reordenado = {c: usuario[c] for c in ordem}

            usuario.clear()

            usuario.update(reordenado)

            alterado = True

        # Peso/altura impossíveis (dados antigos de teste) são descartados.
        peso_ok = isinstance(usuario["peso"], (int, float)) \
            and 1 <= usuario["peso"] <= 500

        altura_ok = isinstance(usuario["altura"], (int, float)) \
            and 0.5 <= usuario["altura"] <= 2.5

        if (usuario["peso"] is not None and not peso_ok) \
                or (usuario["altura"] is not None and not altura_ok):

            if not peso_ok:

                usuario["peso"] = None

            if not altura_ok:

                usuario["altura"] = None

            usuario["imc"] = None

            alterado = True

    return alterado


def carregar_usuarios():
    """
    INICIALIZAÇÃO SEGURA: se data/database.json não existir, é criado
    automaticamente (migrando o arquivo antigo, se houver).
    """

    with _trava:

        os.makedirs(DATA_DIR, exist_ok=True)

        origem = DB_FILE

        if not os.path.exists(DB_FILE) and os.path.exists(LEGACY_DB_FILE):

            origem = LEGACY_DB_FILE

        usuarios = []

        if os.path.exists(origem):

            try:

                with open(origem, "r", encoding="utf-8") as arquivo:

                    usuarios = json.load(arquivo)

            except (json.JSONDecodeError, OSError):

                usuarios = []

        alterado = normalizar_usuarios(usuarios)

        if alterado or not os.path.exists(DB_FILE):

            salvar_usuarios(usuarios)

        return usuarios


def encontrar_usuario_por_id(user_id):

    if not isinstance(user_id, int):

        return None

    for usuario in carregar_usuarios():

        if usuario["id"] == user_id:

            return usuario

    return None


def encontrar_usuario_por_email(email):
    """Procura em TODOS os registros (inclusive excluídos)."""

    email = (email or "").strip().lower()

    if not email:

        return None

    for usuario in carregar_usuarios():

        if usuario["email"].strip().lower() == email:

            return usuario

    return None


def contar_admins_ativos(usuarios=None):

    usuarios = usuarios if usuarios is not None else carregar_usuarios()

    return sum(
        1 for u in usuarios
        if u["funcao"] == "admin" and not u["excluido"]
    )


def garantir_admin():
    """Cria um administrador padrão se não houver nenhum ativo."""

    with _trava:

        usuarios = carregar_usuarios()

        if contar_admins_ativos(usuarios) > 0:

            return

        registro = novo_registro(
            proximo_id(usuarios),
            "Administrador",
            "admin@fitnessfy.com",
            os.environ.get("ADMIN_SENHA") or "Admin@123",
            funcao="admin"
        )

        usuarios.append(registro)

        salvar_usuarios(usuarios)


garantir_admin()


# ============================================================
# FOTO DE PERFIL (static/uploads/)
# ============================================================

def detectar_tipo_imagem(dados):
    """Confere o conteúdo real do arquivo (não confia na extensão)."""

    if dados.startswith(b"\x89PNG\r\n\x1a\n"):

        return "png"

    if dados.startswith(b"\xff\xd8\xff"):

        return "jpg"

    if dados[:6] in (b"GIF87a", b"GIF89a"):

        return "gif"

    if dados[:4] == b"RIFF" and dados[8:12] == b"WEBP":

        return "webp"

    return None


def ler_foto(arquivo):
    """
    Valida a foto enviada. Devolve (dados, tipo, erro).
    Sem arquivo => (None, None, None) e vale o avatar padrão.
    """

    if arquivo is None or not arquivo.filename:

        return None, None, None

    dados = arquivo.read(MAX_FOTO_BYTES + 1)

    if len(dados) > MAX_FOTO_BYTES:

        return None, None, "A foto deve ter no máximo 2 MB."

    tipo = detectar_tipo_imagem(dados)

    if tipo is None:

        return None, None, "Envie uma imagem PNG, JPG, GIF ou WEBP."

    return dados, tipo, None


def gravar_foto(dados, tipo, user_id):
    """Salva como static/uploads/usuario_<id>.<ext> e devolve o caminho."""

    os.makedirs(UPLOAD_DIR, exist_ok=True)

    for antiga in glob.glob(os.path.join(UPLOAD_DIR, f"usuario_{user_id}.*")):

        os.remove(antiga)

    nome = f"usuario_{user_id}.{tipo}"

    with open(os.path.join(UPLOAD_DIR, nome), "wb") as arquivo:

        arquivo.write(dados)

    return f"static/uploads/{nome}"


# ============================================================
# VALIDAÇÃO
# ============================================================

def validar_nome_email(form):

    nome = form.get("nome", "").strip()

    email = form.get("email", "").strip()

    if len(nome) < 2 or len(nome) > 80:

        return None, "Informe um nome com 2 a 80 caracteres."

    if not EMAIL_REGEX.match(email) or len(email) > 120:

        return None, "Informe um e-mail válido."

    return {"nome": nome, "email": email}, None


def validar_fisicos(form, obrigatorios=True):
    """Idade, sexo, peso e altura (usados pela calculadora de IMC)."""

    sexo = form.get("sexo", "").strip()

    if sexo not in ("", "masculino", "feminino"):

        return None, "Selecione uma opção de sexo válida."

    try:

        idade = int(form.get("idade", "").strip())

        peso = float(form.get("peso", "").strip().replace(",", "."))

        altura = float(form.get("altura", "").strip().replace(",", "."))

    except ValueError:

        return None, "Informe valores numéricos para idade, peso e altura."

    if not 1 <= idade <= 120:

        return None, "Informe uma idade entre 1 e 120 anos."

    if not 1 <= peso <= 500:

        return None, "Informe um peso entre 1 e 500 kg."

    if not 0.5 <= altura <= 2.5:

        return None, "Informe uma altura entre 0,50 e 2,50 m."

    return {
        "sexo": sexo or None,
        "idade": idade,
        "peso": peso,
        "altura": altura
    }, None


def validar_nova_senha(senha, confirmacao=None):

    if len(senha) < SENHA_MINIMA:

        return f"A senha precisa ter pelo menos {SENHA_MINIMA} caracteres."

    if confirmacao is not None and senha != confirmacao:

        return "A confirmação não é igual à senha."

    return None


# ============================================================
# PROTEÇÃO DE ROTAS
# ============================================================

def quer_json():
    """Requisições de API recebem JSON; navegadores recebem HTML."""

    return (
        request.path.startswith("/api/")
        or request.is_json
        or request.accept_mimetypes.best == "application/json"
    )


def resposta_erro(status, titulo, mensagem, subtitulo=None):

    if quer_json():

        return jsonify({"erro": mensagem}), status

    return render_template(
        "erro.html",
        status=status,
        titulo=titulo,
        subtitulo=subtitulo,
        mensagem=mensagem
    ), status


def usuario_da_sessao():
    """
    Devolve o usuário se houver um user_id VÁLIDO na sessão:
    o registro precisa existir e não estar excluído.
    """

    usuario = encontrar_usuario_por_id(session.get("user_id"))

    if usuario is None or usuario["excluido"]:

        return None

    return usuario


def limpar_login_da_sessao():

    for chave in ("user_id", "email", "funcao"):

        session.pop(chave, None)


def login_required(funcao):
    """Sem user_id válido na session: HTTP 401 Unauthorized."""

    @wraps(funcao)
    def protegida(*args, **kwargs):

        usuario = usuario_da_sessao()

        if usuario is None:

            limpar_login_da_sessao()

            return resposta_erro(
                401,
                "HTTP 401: Não autorizado",
                "Você precisa estar logado para acessar esta página. "
                "Por favor, autentique-se para continuar.",
                "Acesso Restrito"
            )

        # O banco é a fonte da verdade (função e e-mail podem mudar).
        session["funcao"] = usuario["funcao"]

        session["email"] = usuario["email"]

        g.usuario = usuario

        return funcao(*args, **kwargs)

    return protegida


def admin_required(funcao):
    """Exige login E funcao == 'admin'. Sem login: 401. Comum: 403."""

    @wraps(funcao)
    @login_required
    def protegida(*args, **kwargs):

        if session.get("funcao") != "admin":

            return resposta_erro(
                403,
                "HTTP 403 Forbidden",
                "Sua conta não possui permissão de administrador "
                "para acessar esta área.",
                "Acesso Restrito a Administradores"
            )

        return funcao(*args, **kwargs)

    return protegida


@app.errorhandler(404)
def pagina_nao_encontrada(_erro):

    return resposta_erro(
        404,
        "Página não encontrada",
        "O endereço que você tentou abrir não existe."
    )


@app.errorhandler(405)
def metodo_nao_permitido(_erro):

    return resposta_erro(
        405,
        "Ação não permitida",
        "Esta ação não é permitida neste endereço."
    )


@app.errorhandler(413)
def arquivo_grande(_erro):

    return resposta_erro(
        413,
        "Arquivo muito grande",
        "O envio passou do tamanho permitido (foto de até 2 MB)."
    )


# ============================================================
# CONTEXTO DOS TEMPLATES
# ============================================================

def url_foto(usuario):
    """Endereço da foto de perfil (ou do avatar padrão)."""

    caminho = (usuario or {}).get("foto_perfil") or AVATAR_PADRAO

    relativo = caminho[len("static/"):] if caminho.startswith("static/") else caminho

    arquivo = os.path.join(STATIC_DIR, relativo)

    if not os.path.isfile(arquivo):

        relativo = AVATAR_PADRAO[len("static/"):]

        arquivo = os.path.join(STATIC_DIR, relativo)

    versao = int(os.path.getmtime(arquivo)) if os.path.isfile(arquivo) else 0

    return url_for("static", filename=relativo, v=versao)


@app.context_processor
def injetar_contexto():

    return {
        "dias_sessao": app.permanent_session_lifetime.days,
        "url_foto": url_foto
    }


# ============================================================
# PÁGINAS PÚBLICAS
# ============================================================

@app.route("/")
def index():

    return render_template("index.html")


@app.route("/about")
def about():

    return render_template("about.html")


# ============================================================
# CREATE: CADASTRO
# ============================================================

def criar_usuario(form, arquivo_foto, funcao):
    """
    Valida e cria um usuário. Devolve (usuario, erro).
    Usado pelo cadastro público e pelo painel admin.
    """

    dados, erro = validar_nome_email(form)

    senha = form.get("senha", "")

    if erro is None:

        erro = validar_nova_senha(senha, form.get("confirmar_senha", ""))

    if erro is None and encontrar_usuario_por_email(dados["email"]):

        erro = (
            "Este e-mail já está cadastrado "
            "(pode ser uma conta desativada: peça a um administrador "
            "para reativá-la)."
        )

    foto_dados, foto_tipo = None, None

    if erro is None:

        foto_dados, foto_tipo, erro = ler_foto(arquivo_foto)

    if erro:

        return None, erro

    with _trava:

        usuarios = carregar_usuarios()

        registro = novo_registro(
            proximo_id(usuarios),
            dados["nome"],
            dados["email"],
            senha,
            funcao=funcao
        )

        if foto_dados:

            registro["foto_perfil"] = gravar_foto(
                foto_dados,
                foto_tipo,
                registro["id"]
            )

        usuarios.append(registro)

        salvar_usuarios(usuarios)

    return registro, None


@app.route("/cadastro", methods=["GET", "POST"])
@app.route("/register", methods=["GET", "POST"])
def cadastro():

    if request.method == "GET":

        if usuario_da_sessao():

            return redirect(url_for("index"))

        return render_template("register.html", erro=None, form={})

    # Cadastro público: SEMPRE nasce "comum". (Quem pode criar
    # administradores é o painel admin; uma função enviada no formulário
    # por um visitante é ignorada.)
    registro, erro = criar_usuario(
        request.form,
        request.files.get("foto"),
        "comum"
    )

    if erro:

        return render_template(
            "register.html",
            erro=erro,
            form=request.form
        ), 400

    return redirect(url_for("login", cadastro="sucesso"))


# ============================================================
# LOGIN E LOGOUT
# ============================================================

def valor_marcado(valor):

    return valor in (True, 1, "on", "true", "1", "sim")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":

        if usuario_da_sessao():

            return redirect(url_for("index"))

        return render_template(
            "login.html",
            erro=None,
            email="",
            cadastro_sucesso=request.args.get("cadastro")
        )

    # O front-end envia JSON (fetch); sem JavaScript o formulário
    # comum também funciona.
    dados = request.get_json(silent=True) if request.is_json else request.form

    dados = dados or {}

    email = (dados.get("email") or "").strip()

    senha = dados.get("senha") or ""

    lembrar = valor_marcado(dados.get("lembrar"))

    erro = None

    status = 200

    usuario = None

    if not email or not senha:

        erro, status = "Informe seu e-mail e sua senha.", 400

    else:

        usuario = encontrar_usuario_por_email(email)

        # VALIDAÇÃO DO LOGIN: check_password_hash(hash_salvo, senha)
        hash_salvo = usuario["senha_hash"] if usuario else HASH_FALSO

        senha_correta = check_password_hash(hash_salvo, senha)

        if usuario is None or not senha_correta:

            erro, status = (
                "E-mail ou senha incorretos. Confira os dados e tente de novo.",
                401
            )

        elif usuario["excluido"]:

            # Só quem acertou a senha descobre que a conta foi desativada.
            erro, status = (
                "Esta conta foi desativada. Fale com um administrador "
                "para reativá-la.",
                403
            )

    if erro:

        if request.is_json:

            return jsonify({"ok": False, "erro": erro}), status

        return render_template(
            "login.html",
            erro=erro,
            email=email,
            cadastro_sucesso=None
        ), status

    # SESSÃO: apenas os dados essenciais (user_id, email e funcao).
    session.clear()

    session["user_id"] = usuario["id"]

    session["email"] = usuario["email"]

    session["funcao"] = usuario["funcao"]

    # Só marca como permanente se pediu "Manter conectado"; assim a
    # sessão temporária guarda exclusivamente user_id, email e funcao.
    if lembrar:

        session.permanent = True

    if request.is_json:

        return jsonify({"ok": True, "redirect": url_for("index")})

    return redirect(url_for("index"))


@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ============================================================
# READ: PERFIL
# ============================================================

@app.route("/profile")
@login_required
def profile():

    # Nunca enviamos senha_hash para o template.
    usuario = {
        chave: valor
        for chave, valor in g.usuario.items()
        if chave != "senha_hash"
    }

    imc = usuario.get("imc")

    return render_template(
        "profile.html",
        usuario=usuario,
        classificacao=classificar_imc(imc) if imc else None,
        sessao_permanente=session.permanent
    )


# ============================================================
# UPDATE: EDITAR PERFIL
# ============================================================

@app.route("/profile/editar", methods=["GET", "POST"])
@login_required
def editar_perfil():

    usuario = g.usuario

    if request.method == "GET":

        return render_template(
            "editar_usuario.html",
            usuario=usuario,
            form=usuario,
            erro=None
        )

    dados, erro = validar_nome_email(request.form)

    senha_atual = request.form.get("senha_atual", "")

    nova_senha = request.form.get("nova_senha", "")

    if erro is None:

        outro = encontrar_usuario_por_email(dados["email"])

        if outro and outro["id"] != usuario["id"]:

            erro = "Este e-mail já está em uso por outra conta."

    # Troca de senha: só se a pessoa preencher "nova senha".
    if erro is None and nova_senha:

        if not check_password_hash(usuario["senha_hash"], senha_atual):

            erro = "A senha atual está incorreta."

        else:

            erro = validar_nova_senha(nova_senha)

    foto_dados, foto_tipo = None, None

    if erro is None:

        foto_dados, foto_tipo, erro = ler_foto(request.files.get("foto"))

    if erro:

        return render_template(
            "editar_usuario.html",
            usuario=usuario,
            form=request.form,
            erro=erro
        ), 400

    with _trava:

        usuarios = carregar_usuarios()

        for item in usuarios:

            if item["id"] == usuario["id"]:

                # data_cadastro e funcao NUNCA são alteradas aqui.
                item["nome"] = dados["nome"]

                item["email"] = dados["email"]

                if nova_senha:

                    # Nova senha => obrigatoriamente um novo hash.
                    item["senha_hash"] = gerar_hash_senha(nova_senha)

                if foto_dados:

                    item["foto_perfil"] = gravar_foto(
                        foto_dados,
                        foto_tipo,
                        item["id"]
                    )

                break

        salvar_usuarios(usuarios)

    session["email"] = dados["email"]

    flash("Perfil atualizado com sucesso.", "ok")

    return redirect(url_for("profile"))


# ============================================================
# DELETE: EXCLUSÃO LÓGICA DA PRÓPRIA CONTA
# ============================================================

@app.route("/profile/excluir", methods=["POST"])
@login_required
def excluir_conta():

    usuario = g.usuario

    if not check_password_hash(
        usuario["senha_hash"],
        request.form.get("senha", "")
    ):

        flash("Senha incorreta. Sua conta não foi excluída.", "erro")

        return redirect(url_for("editar_perfil"))

    with _trava:

        usuarios = carregar_usuarios()

        if usuario["funcao"] == "admin" \
                and contar_admins_ativos(usuarios) <= 1:

            flash(
                "Você é o único administrador ativo. Promova outra "
                "pessoa antes de excluir esta conta.",
                "erro"
            )

            return redirect(url_for("editar_perfil"))

        for item in usuarios:

            if item["id"] == usuario["id"]:

                # Soft delete: o registro continua no arquivo.
                item["excluido"] = True

                break

        salvar_usuarios(usuarios)

    session.clear()

    flash("Sua conta foi excluída e você foi desconectado.", "ok")

    return redirect(url_for("login"))


# ============================================================
# IMC: CALCULAR E ALTERAR
# ============================================================

def renderizar_imc(
    modo,
    peso,
    altura,
    idade,
    sexo,
    form,
    erro=None,
    status=200
):
    """
    modo = "usuario"   -> dados do usuário logado (podem ser alterados)
    modo = "visitante" -> cálculo rápido, nada é salvo
    """

    resultado = None

    if peso and altura:

        resultado = montar_resultado_imc(peso, altura, idade, sexo)

    return render_template(
        "imc.html",
        modo=modo,
        logado=bool(session.get("user_id")),
        resultado=resultado,
        peso=peso,
        altura=altura,
        idade=idade,
        sexo=sexo,
        form=form,
        erro=erro
    ), status


@app.route("/imc", methods=["GET", "POST"])
@login_required
def imc_pagina():

    usuario = g.usuario

    if request.method == "POST":

        # Se idade/sexo não vierem (ex.: cálculo rápido da página
        # inicial), mantém o que já está salvo no perfil.
        idade_enviada = request.form.get("idade", "").strip()

        sexo_enviado = (
            request.form.get("sexo", "")
            if "sexo" in request.form
            else (usuario.get("sexo") or "")
        )

        entrada = {
            "sexo": sexo_enviado,
            "idade": idade_enviada or str(usuario.get("idade") or ""),
            "peso": request.form.get("peso", ""),
            "altura": request.form.get("altura", "")
        }

        dados, erro = validar_fisicos(entrada)

        if erro:

            return renderizar_imc(
                "usuario",
                usuario.get("peso"),
                usuario.get("altura"),
                usuario.get("idade"),
                usuario.get("sexo"),
                form=request.form,
                erro=erro,
                status=400
            )

        # UPDATE: altera peso, altura, idade, sexo e recalcula o IMC.
        with _trava:

            usuarios = carregar_usuarios()

            for item in usuarios:

                if item["id"] == usuario["id"]:

                    item.update(dados)

                    item["imc"] = round(
                        calcular_imc(dados["peso"], dados["altura"]),
                        2
                    )

                    break

            salvar_usuarios(usuarios)

        flash("IMC calculado e salvo no seu perfil.", "ok")

        return redirect(url_for("imc_pagina"))

    return renderizar_imc(
        "usuario",
        usuario.get("peso"),
        usuario.get("altura"),
        usuario.get("idade"),
        usuario.get("sexo"),
        form={
            "peso": usuario.get("peso") or "",
            "altura": usuario.get("altura") or "",
            "idade": usuario.get("idade") or "",
            "sexo": usuario.get("sexo") or ""
        }
    )


@app.route("/imc/<peso>/<altura>")
def imc_visitante(peso, altura):
    """Cálculo rápido aberto a todos (usado na página inicial)."""

    idade_texto = request.args.get("idade", "")

    sexo = request.args.get("sexo", "")

    form = {
        "peso": peso,
        "altura": altura,
        "idade": idade_texto,
        "sexo": sexo
    }

    try:

        peso_num = float(peso.replace(",", "."))

        altura_num = float(altura.replace(",", "."))

        if not (1 <= peso_num <= 500 and 0.5 <= altura_num <= 2.5):

            raise ValueError

    except ValueError:

        return renderizar_imc(
            "visitante",
            None,
            None,
            None,
            None,
            form=form,
            erro="Informe um peso entre 1 e 500 kg e uma altura "
                 "entre 0,50 e 2,50 m.",
            status=400
        )

    try:

        idade = int(idade_texto) if idade_texto else None

    except ValueError:

        idade = None

    return renderizar_imc(
        "visitante",
        peso_num,
        altura_num,
        idade,
        sexo,
        form=form
    )


# ============================================================
# CALCULADORA MATEMÁTICA
# ============================================================

@app.route("/math")
def math_calculator():

    return redirect(url_for("index", _anchor="calculators"))


@app.route("/math/<op>/<a>/<b>")
def math(op, a, b):

    def pagina(erro=None, resultado=None, numero_a=None, numero_b=None,
               simbolo="", nome_operacao=""):

        return render_template(
            "math_result.html",
            erro=erro,
            resultado=resultado,
            numero_a=numero_a,
            numero_b=numero_b,
            simbolo=simbolo,
            nome_operacao=nome_operacao
        )

    try:

        numero_a = float(a)

        numero_b = float(b)

    except (ValueError, TypeError):

        return pagina(erro="Os números informados são inválidos.")

    operacoes = {
        "soma": ("+", "Soma"),
        "subtracao": ("−", "Subtração"),
        "multiplicacao": ("×", "Multiplicação"),
        "divisao": ("÷", "Divisão")
    }

    if op not in operacoes:

        return pagina(
            erro="Operação inválida.",
            numero_a=numero_a,
            numero_b=numero_b
        )

    simbolo, nome_operacao = operacoes[op]

    if op == "soma":

        resultado = numero_a + numero_b

    elif op == "subtracao":

        resultado = numero_a - numero_b

    elif op == "multiplicacao":

        resultado = numero_a * numero_b

    else:

        if numero_b == 0:

            return pagina(
                erro="Não é possível dividir por zero.",
                numero_a=numero_a,
                numero_b=numero_b,
                simbolo=simbolo,
                nome_operacao=nome_operacao
            )

        resultado = numero_a / numero_b

    return pagina(
        resultado=resultado,
        numero_a=numero_a,
        numero_b=numero_b,
        simbolo=simbolo,
        nome_operacao=nome_operacao
    )


# ============================================================
# PAINEL ADMINISTRATIVO (funcao == 'admin')
# ============================================================

def estatisticas(usuarios):

    limite = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")

    ativos = [u for u in usuarios if not u["excluido"]]

    return {
        "total": len(usuarios),
        "ativos": len(ativos),
        "excluidos": len(usuarios) - len(ativos),
        "admins": sum(1 for u in ativos if u["funcao"] == "admin"),
        "comuns": sum(1 for u in ativos if u["funcao"] == "comum"),
        "recentes": sum(1 for u in usuarios if u["data_cadastro"] >= limite)
    }


@app.route("/admin")
@app.route("/admin/usuarios")
@admin_required
def admin_dashboard():

    usuarios = carregar_usuarios()

    return render_template(
        "admin_dashboard.html",
        usuarios=usuarios,
        stats=estatisticas(usuarios)
    )


@app.route("/admin/usuarios/novo", methods=["GET", "POST"])
@admin_required
def admin_novo_usuario():

    if request.method == "GET":

        return render_template(
            "admin_usuario_form.html",
            alvo=None,
            form={},
            erro=None
        )

    funcao = request.form.get("funcao", "comum")

    if funcao not in FUNCOES:

        funcao = "comum"

    registro, erro = criar_usuario(
        request.form,
        request.files.get("foto"),
        funcao
    )

    if erro:

        return render_template(
            "admin_usuario_form.html",
            alvo=None,
            form=request.form,
            erro=erro
        ), 400

    flash(f"Usuário {registro['nome']} criado.", "ok")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/usuarios/<int:user_id>/editar", methods=["GET", "POST"])
@admin_required
def admin_editar_usuario(user_id):

    alvo = encontrar_usuario_por_id(user_id)

    if alvo is None:

        flash("Usuário não encontrado.", "erro")

        return redirect(url_for("admin_dashboard"))

    if request.method == "GET":

        return render_template(
            "admin_usuario_form.html",
            alvo=alvo,
            form=alvo,
            erro=None
        )

    dados, erro = validar_nome_email(request.form)

    funcao = request.form.get("funcao", alvo["funcao"])

    nova_senha = request.form.get("nova_senha", "")

    if erro is None:

        outro = encontrar_usuario_por_email(dados["email"])

        if outro and outro["id"] != alvo["id"]:

            erro = "Este e-mail já está em uso por outra conta."

    if erro is None and funcao not in FUNCOES:

        erro = "Função inválida."

    if erro is None and user_id == g.usuario["id"] \
            and funcao != alvo["funcao"]:

        erro = "Você não pode alterar a sua própria função."

    if erro is None and nova_senha:

        erro = validar_nova_senha(nova_senha)

    if erro:

        return render_template(
            "admin_usuario_form.html",
            alvo=alvo,
            form=request.form,
            erro=erro
        ), 400

    with _trava:

        usuarios = carregar_usuarios()

        if alvo["funcao"] == "admin" and funcao == "comum" \
                and not alvo["excluido"] \
                and contar_admins_ativos(usuarios) <= 1:

            return render_template(
                "admin_usuario_form.html",
                alvo=alvo,
                form=request.form,
                erro="Este é o único administrador ativo."
            ), 400

        for item in usuarios:

            if item["id"] == user_id:

                item["nome"] = dados["nome"]

                item["email"] = dados["email"]

                item["funcao"] = funcao

                if nova_senha:

                    item["senha_hash"] = gerar_hash_senha(nova_senha)

                break

        salvar_usuarios(usuarios)

    if user_id == g.usuario["id"]:

        session["email"] = dados["email"]

    flash(f"Usuário {dados['nome']} atualizado.", "ok")

    return redirect(url_for("admin_dashboard"))


def alterar_status_usuario(user_id, excluido):
    """Exclusão lógica (excluido=True) ou reativação (False)."""

    with _trava:

        usuarios = carregar_usuarios()

        alvo = next((u for u in usuarios if u["id"] == user_id), None)

        if alvo is None:

            flash("Usuário não encontrado.", "erro")

        elif excluido and user_id == g.usuario["id"]:

            flash(
                "Para excluir a sua própria conta use a página de perfil.",
                "erro"
            )

        elif excluido and alvo["funcao"] == "admin" \
                and contar_admins_ativos(usuarios) <= 1:

            flash("Este é o único administrador ativo.", "erro")

        else:

            alvo["excluido"] = excluido

            salvar_usuarios(usuarios)

            flash(
                f"Conta de {alvo['nome']} "
                + ("excluída (exclusão lógica)." if excluido else "reativada."),
                "ok"
            )

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/usuarios/<int:user_id>/excluir", methods=["POST"])
@admin_required
def admin_excluir_usuario(user_id):

    return alterar_status_usuario(user_id, True)


@app.route("/admin/usuarios/<int:user_id>/reativar", methods=["POST"])
@admin_required
def admin_reativar_usuario(user_id):

    return alterar_status_usuario(user_id, False)


# ============================================================
# API
# ============================================================

@app.route("/api/me")
@login_required
def api_me():
    """Rota de API protegida: sem login responde 401 em JSON."""

    return jsonify({
        "user_id": session["user_id"],
        "email": session["email"],
        "funcao": session["funcao"],
        "nome": g.usuario["nome"]
    })


# ============================================================
# SESSÃO - PÁGINA DIDÁTICA
# ============================================================

def decodificar_cookie_sessao(cookie):
    """
    Abre o cookie "session" do Flask para mostrar que ele é
    ASSINADO, mas NÃO CRIPTOGRAFADO.

    Formato: <payload>.<carimbo de tempo>.<assinatura>
    O payload é só JSON em base64 (às vezes comprimido com zlib).
    Qualquer pessoa consegue LER; ninguém consegue ALTERAR sem a
    SECRET_KEY, pois a assinatura deixaria de bater.
    """

    if not cookie:

        return None

    try:

        comprimido = cookie.startswith(".")

        texto = cookie[1:] if comprimido else cookie

        payload, carimbo, assinatura = texto.split(".")

        bruto = base64.urlsafe_b64decode(
            payload + "=" * (-len(payload) % 4)
        )

        if comprimido:

            bruto = zlib.decompress(bruto)

        conteudo = json.loads(bruto)

    except (ValueError, zlib.error):

        return None

    # "_flashes" são os avisos de uma só vez do Flask (flash).
    conteudo.pop("_flashes", None)

    return {
        "payload": payload,
        "carimbo": carimbo,
        "assinatura": assinatura,
        "comprimido": comprimido,
        "conteudo": json.dumps(conteudo, ensure_ascii=False, indent=2)
    }


def chave_demo_valida(chave):

    return bool(re.fullmatch(r"[A-Za-z0-9_]{1,30}", chave))


def avisar(texto, codigo=None, categoria="ok"):

    flash({"texto": texto, "codigo": codigo}, categoria)


@app.route("/sessao")
def sessao():

    # ID DE SESSÃO: criado só quando a pessoa visita esta página, para
    # a sessão de login guardar apenas user_id, email e funcao.
    if "sid" not in session:

        session["sid"] = uuid.uuid4().hex

        session["visitas"] = 0

    session["visitas"] = session.get("visitas", 0) + 1

    # Só os avisos da página de sessão (dicionários); os avisos
    # comuns do site (texto) são exibidos pelo base.html.
    avisos = [
        (categoria, aviso)
        for categoria, aviso in get_flashed_messages(with_categories=True)
        if isinstance(aviso, dict)
    ]

    dados = dict(session)

    # Cookie que o Flask enviará ao navegador nesta resposta.
    cookie_atual = (
        app.session_interface
        .get_signing_serializer(app)
        .dumps(dados)
    )

    demo = [
        (chave[len(PREFIXO_DEMO):], valor)
        for chave, valor in dados.items()
        if chave.startswith(PREFIXO_DEMO)
    ]

    expira_em = None

    if session.permanent:

        expira_em = (
            datetime.now() + app.permanent_session_lifetime
        ).strftime("%d/%m/%Y às %H:%M")

    usuario = usuario_da_sessao()

    return render_template(
        "sessao.html",
        avisos=avisos,
        dados_json=json.dumps(dados, ensure_ascii=False, indent=2),
        cookie=cookie_atual,
        cookie_decodificado=decodificar_cookie_sessao(cookie_atual),
        demo=demo,
        sid=session.get("sid"),
        requisicoes=session.get("visitas", 0),
        permanente=session.permanent,
        expira_em=expira_em,
        nome=usuario["nome"] if usuario else None
    )


@app.route("/sessao/definir", methods=["POST"])
def sessao_definir():

    chave = request.form.get("chave", "").strip()

    valor = request.form.get("valor", "").strip()[:100]

    if not chave_demo_valida(chave):

        avisar(
            "Use de 1 a 30 letras, números ou _ na chave.",
            categoria="erro"
        )

        return redirect(url_for("sessao", _anchor="lab"))

    chave_real = PREFIXO_DEMO + chave

    quantidade = sum(1 for k in session if k.startswith(PREFIXO_DEMO))

    # O cookie tem limite de ~4 KB: não deixamos crescer sem fim.
    if chave_real not in session and quantidade >= MAX_CHAVES_DEMO:

        avisar(
            f"Limite de {MAX_CHAVES_DEMO} chaves na demonstração. "
            "Remova alguma antes de criar outra.",
            categoria="erro"
        )

        return redirect(url_for("sessao", _anchor="lab"))

    # ATRIBUIR valor a uma variável de sessão
    session[chave_real] = valor

    avisar(
        "Valor atribuído à sessão.",
        f"session[\"{chave_real}\"] = {valor!r}"
    )

    return redirect(url_for("sessao", _anchor="lab"))


@app.route("/sessao/ler", methods=["POST"])
def sessao_ler():

    chave = request.form.get("chave", "").strip()

    if not chave_demo_valida(chave):

        avisar("Informe o nome de uma chave válida.", categoria="erro")

        return redirect(url_for("sessao", _anchor="lab"))

    chave_real = PREFIXO_DEMO + chave

    # LER valor de uma variável de sessão.
    # get() devolve None se a chave não existir;
    # session["chave"] lançaria KeyError.
    valor = session.get(chave_real)

    avisar(
        "Valor lido da sessão."
        if valor is not None
        else "Essa chave não existe na sessão: get() devolveu None.",
        f"session.get(\"{chave_real}\") -> {valor!r}"
    )

    return redirect(url_for("sessao", _anchor="lab"))


@app.route("/sessao/remover", methods=["POST"])
def sessao_remover():

    chave = request.form.get("chave", "").strip()

    if not chave_demo_valida(chave):

        avisar("Informe o nome de uma chave válida.", categoria="erro")

        return redirect(url_for("sessao", _anchor="lab"))

    chave_real = PREFIXO_DEMO + chave

    existia = chave_real in session

    # REMOVER apenas UMA chave (as outras continuam).
    # O segundo argumento (None) evita KeyError se ela não existir.
    session.pop(chave_real, None)

    avisar(
        "Chave removida; o resto da sessão continua intacto."
        if existia
        else "Essa chave já não existia.",
        f"session.pop(\"{chave_real}\", None)"
    )

    return redirect(url_for("sessao", _anchor="lab"))


@app.route("/sessao/limpar", methods=["POST"])
def sessao_limpar():

    # LIMPAR toda a sessão. Atenção: isso apaga também o login.
    session.clear()

    avisar(
        "Toda a sessão foi apagada (inclusive o login). "
        "Repare que o ID de sessão e o cookie mudaram.",
        "session.clear()"
    )

    return redirect(url_for("sessao", _anchor="lab"))


@app.route("/sessao/modo", methods=["POST"])
def sessao_modo():

    permanente = request.form.get("modo") == "permanente"

    # SESSÃO PERMANENTE x TEMPORÁRIA
    session.permanent = permanente

    avisar(
        "Sessão permanente: o cookie agora tem data de validade."
        if permanente
        else "Sessão temporária: o cookie some ao fechar o navegador.",
        f"session.permanent = {permanente}"
    )

    return redirect(url_for("sessao", _anchor="tempo"))


# ============================================================
# EXECUÇÃO
# ============================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )

document.addEventListener("DOMContentLoaded", function () {

    const form = document.getElementById("login-form");
    const email = document.getElementById("email");
    const senha = document.getElementById("senha");
    const lembrar = document.getElementById("lembrar");
    const erro = document.getElementById("login-error");
    const togglePassword = document.getElementById("toggle-password");
    const eyeOpen = document.getElementById("eye-open");
    const eyeClosed = document.getElementById("eye-closed");
    const capsWarning = document.getElementById("caps-warning");


    /* ========================================
       MOSTRAR / OCULTAR SENHA (botão de olho)
    ======================================== */

    if (senha && togglePassword) {

        togglePassword.addEventListener("click", function (event) {

            event.preventDefault();

            const mostrando = senha.type === "text";

            // type="password" oculta, type="text" mostra
            senha.type = mostrando ? "password" : "text";

            if (eyeOpen) {
                eyeOpen.style.display = mostrando ? "block" : "none";
            }

            if (eyeClosed) {
                eyeClosed.style.display = mostrando ? "none" : "block";
            }

            const texto = mostrando ? "Mostrar senha" : "Ocultar senha";

            togglePassword.setAttribute("aria-label", texto);
            togglePassword.setAttribute("title", texto);
        });
    }


    /* ========================================
       DETECTOR DE CAPS LOCK

       O navegador só informa o estado do Caps Lock quando
       acontece um evento de teclado ou de mouse. Por isso
       escutamos a página inteira: basta mexer o mouse, clicar
       ou apertar qualquer tecla (inclusive Tab) para o aviso
       aparecer, mesmo antes de digitar o primeiro caractere.
    ======================================== */

    if (capsWarning) {
        // focus não informa o estado da tecla; guardamos o último estado
        // fornecido por eventos reais de teclado/ponteiro e reaplicamos no foco.
        let capsLockAtivo = null;

        function atualizarAviso(ativo) {
            capsLockAtivo = Boolean(ativo);
            capsWarning.hidden = !capsLockAtivo;
        }

        function verificarCapsLock(event) {
            if (event && typeof event.getModifierState === "function") {
                atualizarAviso(event.getModifierState("CapsLock"));
            }
        }

        ["keydown", "keyup", "mousemove", "mousedown", "click",
            "pointermove", "pointerdown"].forEach(function (nome) {
            document.addEventListener(nome, verificarCapsLock, true);
        });

        // focus não propaga; ouvimos diretamente nos campos e reaplicamos
        // o estado conhecido, inclusive quando o foco veio de Tab/click.
        document.querySelectorAll("input").forEach(function (campo) {
            campo.addEventListener("focus", function (event) {
                verificarCapsLock(event);
                if (capsLockAtivo !== null) {
                    capsWarning.hidden = !capsLockAtivo;
                }
            });
        });
    }


    /* ========================================
       LOGIN (somente na página de login)
    ======================================== */

    if (!form) {
        return;
    }

    const botao = document.getElementById("login-button");

    function mostrarErro(mensagem) {

        if (!erro) {
            return;
        }

        erro.textContent = mensagem;
        erro.hidden = !mensagem;
    }

    form.addEventListener("submit", async function (event) {

        event.preventDefault();

        mostrarErro("");

        const emailValor = email.value.trim();
        const senhaValor = senha.value;

        // Campos vazios: mensagem amigável, sem apagar nada.
        if (!emailValor || !senhaValor) {

            mostrarErro("Informe seu e-mail e sua senha.");

            (emailValor ? senha : email).focus();

            return;
        }

        const textoOriginal = botao ? botao.innerHTML : "";

        if (botao) {
            botao.disabled = true;
            botao.textContent = "Entrando...";
        }

        try {

            const resposta = await fetch(form.action, {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": "application/json",
                    "Accept": "application/json"
                },
                body: JSON.stringify({
                    email: emailValor,
                    senha: senhaValor,
                    lembrar: lembrar ? lembrar.checked : false
                })
            });

            const dados = await resposta.json().catch(function () {
                return {};
            });

            // Sucesso: vai para a página inicial.
            if (resposta.ok && dados.ok) {
                window.location.href = dados.redirect || "/";
                return;
            }

            // Erro: mostra a mensagem e MANTÉM o e-mail digitado.
            mostrarErro(
                dados.erro ||
                "Não foi possível entrar agora. Tente novamente."
            );

            senha.value = "";
            senha.focus();

        } catch (e) {

            mostrarErro(
                "Sem conexão com o servidor. " +
                "Verifique sua internet e tente de novo."
            );

        } finally {

            if (botao) {
                botao.disabled = false;
                botao.innerHTML = textoOriginal;
            }
        }
    });
});

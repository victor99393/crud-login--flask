document.addEventListener("DOMContentLoaded", () => {

    // Clique em uma "chave" de demonstração para preencher
    // os campos de leitura e remoção.
    document.querySelectorAll(".chip").forEach((chip) => {

        chip.addEventListener("click", () => {

            document
                .querySelectorAll(".op-form input[name='chave']")
                .forEach((campo) => {
                    campo.value = chip.dataset.chave;
                });

        });

    });


    // Fecha o aviso da última operação.
    document.querySelectorAll(".toast").forEach((toast) => {

        const fechar = toast.querySelector(".toast-close");

        if (fechar) {
            fechar.addEventListener("click", () => toast.remove());
        }

        setTimeout(() => toast.remove(), 12000);

    });

});

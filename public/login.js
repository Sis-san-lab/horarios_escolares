const form = document.getElementById("formLogin");

form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const btn = document.getElementById("btnLogin");
    const mensaje = document.getElementById("mensaje");

    btn.textContent = "Ingresando...";
    btn.disabled = true;
    mensaje.textContent = "";

    const datos = {
    username: document.getElementById("username").value,
    password: document.getElementById("password").value
};

    try {
        const res = await fetch("/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(datos)
        });

        if (!res.ok) {
            mensaje.textContent = "Email o contraseña incorrectos";
            btn.textContent = "Ingresar";
            btn.disabled = false;
            return;
        }

        const usuario = await res.json();
        localStorage.setItem("usuario", JSON.stringify(usuario));

        if (usuario.rol === "admin") {
            window.location.href = "/admin.html";
        } else {
            window.location.href = "/home.html";
        }

    } catch (err) {
        mensaje.textContent = "Error de conexión";
        btn.textContent = "Ingresar";
        btn.disabled = false;
    }
});
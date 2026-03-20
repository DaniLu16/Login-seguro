const express = require("express");
const sql = require("mssql");
const bcrypt = require("bcrypt");
const session = require("express-session");

const app = express();

app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(session({
    secret: "secreto",
    resave: false,
    saveUninitialized: true
}));

// ✅ CONFIGURACIÓN CORRECTA SQL SERVER (SQL AUTH - SA)
const dbConfig = {
    user: "sa",
    password: "1234",
    server: "DANIELA", // si falla prueba: DANIELA\\SQLEXPRESS
    database: "login_db",
    options: {
        trustServerCertificate: true
    }
};

let intentos = {};

// 🔐 LOGIN
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const ip = req.ip;

    if (!intentos[ip]) intentos[ip] = 0;

    if (intentos[ip] >= 3) {
        return res.send("Demasiados intentos. Intente luego.");
    }

    try {
        await sql.connect(dbConfig);

        const result = await sql.query`
            SELECT * FROM usuarios WHERE email = ${email}
        `;

        if (result.recordset.length === 0) {
            intentos[ip]++;
            return res.send("Usuario no registrado");
        }

        const user = result.recordset[0];

        const valid = await bcrypt.compare(password, user.password);

        if (!valid) {
            intentos[ip]++;
            return res.send("Contraseña incorrecta");
        }

        intentos[ip] = 0;
        req.session.user = user;

        res.redirect("/welcome");

    } catch (err) {
        console.error("ERROR REAL:", err);
        res.send("Error servidor: " + err.message);
    }
});

// 🔐 BIENVENIDA (PROTEGIDA)
app.get("/welcome", (req, res) => {
    if (!req.session.user) {
        return res.send("Acceso denegado");
    }

    res.send("Usuario logueado satisfactoriamente");
});

// 🚀 SERVIDOR
app.listen(3000, () => {
    console.log("Servidor en http://localhost:3000");
});
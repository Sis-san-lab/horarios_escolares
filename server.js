require("dotenv").config();
const db = require("./db");
const express = require("express");
const path = require("path");
const bcrypt = require("bcrypt");

const app = express();

function query(sql, params) {
    return new Promise((resolve, reject) => {
        db.query(sql, params, (err, results) => {
            if (err) reject(err);
            else resolve(results);
        });
    });
}

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// ==========================================
// AUTH — verifica identidad contra la BD
// ==========================================

async function requireAuth(req, res, next) {
    const usuarioId = req.headers["x-usuario-id"];
    if (!usuarioId) return res.status(401).json({ error: "No autorizado" });

    try {
        const result = await query("SELECT id, rol FROM usuarios WHERE id = ?", [usuarioId]);
        if (result.length === 0) return res.status(401).json({ error: "Usuario no encontrado" });
        req.usuario = result[0];
        next();
    } catch (err) {
        res.status(500).json({ error: "Error de autenticación" });
    }
}

async function requireAdmin(req, res, next) {
    const usuarioId = req.headers["x-usuario-id"];
    if (!usuarioId) return res.status(401).json({ error: "No autorizado" });

    try {
        const result = await query("SELECT id, rol FROM usuarios WHERE id = ?", [usuarioId]);
        if (result.length === 0) return res.status(401).json({ error: "Usuario no encontrado" });
        if (result[0].rol !== "admin") return res.status(403).json({ error: "Acceso denegado" });
        req.usuario = result[0];
        next();
    } catch (err) {
        res.status(500).json({ error: "Error de autenticación" });
    }
}

// ==========================================
// USUARIOS
// ==========================================

app.post("/usuarios", requireAdmin, async (req, res) => {
    const { nombre, username, password, rol, colegio_id } = req.body;

    if (!nombre || !username || !password || !rol || !colegio_id) {
        return res.status(400).send("Faltan datos obligatorios");
    }

    try {
        const hash = await bcrypt.hash(password, 10);
        const sql = "INSERT INTO usuarios (nombre, username, password_hash, rol, colegio_id) VALUES (?, ?, ?, ?, ?)";

        db.query(sql, [nombre, username, hash, rol, colegio_id], (err) => {
            if (err) {
                if (err.code === "ER_DUP_ENTRY") return res.status(400).send("El usuario ya existe");
                console.error(err);
                return res.status(500).send("Error del servidor");
            }
            res.send("Usuario creado ✅");
        });
    } catch (err) {
        console.error(err);
        res.status(500).send("Error en hash");
    }
});

app.get("/usuarios", requireAdmin, (req, res) => {
    db.query("SELECT id, nombre, username, rol FROM usuarios", (err, result) => {
        if (err) return res.status(500).send("Error");
        res.json(result);
    });
});

app.delete("/usuarios/:id", requireAdmin, (req, res) => {
    db.query("DELETE FROM usuarios WHERE id = ?", [req.params.id], (err) => {
        if (err) return res.status(500).send("Error al eliminar");
        res.send("OK");
    });
});

// ==========================================
// LOGIN
// ==========================================

app.post("/login", (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) return res.status(400).send("Faltan datos");

    db.query("SELECT * FROM usuarios WHERE username = ?", [username], async (err, result) => {
        if (err) return res.status(500).send("Error");
        if (result.length === 0) return res.status(401).send("Usuario o contraseña incorrectos");

        const usuario = result[0];
        const ok = await bcrypt.compare(password, usuario.password_hash);
        if (!ok) return res.status(401).send("Usuario o contraseña incorrectos");

        res.json({
            id: usuario.id,
            nombre: usuario.nombre,
            rol: usuario.rol,
            username: usuario.username
        });
    });
});

// ==========================================
// DISPONIBILIDAD
// ==========================================

app.post("/disponibilidad", requireAuth, (req, res) => {
    const usuario_id = req.usuario.id;
    const { dia, hora_inicio } = req.body;

    const [hh, mm] = hora_inicio.split(":").map(Number);
    const hora_fin = `${String(hh + 1).padStart(2, "0")}:${String(mm).padStart(2, "0")}:00`;

    const check = "SELECT * FROM disponibilidad WHERE usuario_id = ? AND dia = ? AND hora_inicio = ?";

    db.query(check, [usuario_id, dia, hora_inicio], (err, result) => {
        if (err) return res.status(500).send("Error");
        if (result.length > 0) {
            db.query(
                "DELETE FROM disponibilidad WHERE usuario_id = ? AND dia = ? AND hora_inicio = ?",
                [usuario_id, dia, hora_inicio],
                () => res.send("ELIMINADO")
            );
        } else {
            db.query(
                "INSERT INTO disponibilidad (usuario_id, dia, hora_inicio, hora_fin) VALUES (?, ?, ?, ?)",
                [usuario_id, dia, hora_inicio, hora_fin],
                () => res.send("GUARDADO")
            );
        }
    });
});

app.get("/disponibilidad/:id", requireAuth, (req, res) => {
    db.query(
        "SELECT dia, hora_inicio FROM disponibilidad WHERE usuario_id = ?",
        [req.params.id],
        (err, result) => {
            if (err) return res.status(500).send("Error");
            res.json(result);
        }
    );
});

// ==========================================
// MATERIAS / CURSOS
// ==========================================

app.get("/materias", requireAuth, (req, res) => {
    db.query("SELECT * FROM materias ORDER BY nombre", (err, result) => {
        if (err) return res.status(500).send("Error");
        res.json(result);
    });
});

app.get("/cursos", requireAuth, (req, res) => {
    db.query("SELECT id, anio, division, turno, orientacion FROM cursos ORDER BY anio, division", (err, result) => {
        if (err) return res.status(500).send("Error");
        res.json(result);
    });
});

// ==========================================
// DOCENTE — RELACIONES
// ==========================================

app.post("/docente-materia", requireAuth, (req, res) => {
    const docente_id = req.usuario.id;
    const { materia_id } = req.body;
    db.query(
        "INSERT IGNORE INTO docente_materia (docente_id, materia_id) VALUES (?, ?)",
        [docente_id, materia_id],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

app.delete("/docente-materia", requireAuth, (req, res) => {
    const docente_id = req.usuario.id;
    const { materia_id } = req.body;
    db.query(
        "DELETE FROM docente_materia WHERE docente_id = ? AND materia_id = ?",
        [docente_id, materia_id],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

app.post("/docente-curso", requireAuth, (req, res) => {
    const docente_id = req.usuario.id;
    const { curso_id } = req.body;
    db.query(
        "INSERT IGNORE INTO docente_curso (docente_id, curso_id) VALUES (?, ?)",
        [docente_id, curso_id],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

app.delete("/docente-curso", requireAuth, (req, res) => {
    const docente_id = req.usuario.id;
    const { curso_id } = req.body;
    db.query(
        "DELETE FROM docente_curso WHERE docente_id = ? AND curso_id = ?",
        [docente_id, curso_id],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

// ==========================================
// OTRAS ESCUELAS
// ==========================================

app.post("/otras-escuelas", requireAuth, (req, res) => {
    const docente_id = req.usuario.id;
    const { nombre_escuela, dia, hora_inicio, hora_fin } = req.body;
    db.query(
        "INSERT INTO otras_escuelas (docente_id, nombre_escuela, dia, hora_inicio, hora_fin) VALUES (?, ?, ?, ?, ?)",
        [docente_id, nombre_escuela, dia, hora_inicio, hora_fin],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

app.get("/otras-escuelas/:docente_id", requireAuth, (req, res) => {
    db.query(
        "SELECT * FROM otras_escuelas WHERE docente_id = ?",
        [req.params.docente_id],
        (err, result) => {
            if (err) return res.status(500).send("Error");
            res.json(result);
        }
    );
});

app.delete("/otras-escuelas/:id", requireAuth, (req, res) => {
    db.query("DELETE FROM otras_escuelas WHERE id = ?", [req.params.id], (err) => {
        if (err) return res.status(500).send("Error");
        res.send("OK");
    });
});

// ==========================================
// DOCENTE COMPLETO
// ==========================================

app.get("/docente-completo", requireAuth, async (req, res) => {
    const docente_id = req.usuario.id;

    try {
        const usuario = await query("SELECT id, nombre, rol, estado FROM usuarios WHERE id = ?", [docente_id]);
        const disponibilidad = await query("SELECT dia, hora_inicio, hora_fin FROM disponibilidad WHERE usuario_id = ?", [docente_id]);
        const materias = await query("SELECT m.id, m.nombre FROM docente_materia dm JOIN materias m ON m.id = dm.materia_id WHERE dm.docente_id = ?", [docente_id]);
        const cursos = await query("SELECT c.id, c.anio, c.division, c.turno, c.orientacion FROM docente_curso dc JOIN cursos c ON c.id = dc.curso_id WHERE dc.docente_id = ?", [docente_id]);
        const otras = await query("SELECT id, nombre_escuela, dia, hora_inicio, hora_fin FROM otras_escuelas WHERE docente_id = ?", [docente_id]);

        res.json({ ...usuario[0], disponibilidad, materias, cursos, otras_escuelas: otras });
    } catch (err) {
        console.log(err);
        res.status(500).send("Error al obtener datos completos");
    }
});

// ==========================================
// ESTADO DEL DOCENTE
// ==========================================

app.put("/usuarios/:id/estado", requireAuth, (req, res) => {
    const { estado } = req.body;
    const targetId = parseInt(req.params.id);

    // Un docente solo puede cambiar su propio estado
    // Un admin puede cambiar el de cualquiera
    if (req.usuario.rol !== "admin" && req.usuario.id !== targetId) {
        return res.status(403).send("No autorizado");
    }

    db.query(
        "UPDATE usuarios SET estado = ? WHERE id = ?",
        [estado, targetId],
        (err) => {
            if (err) return res.status(500).send("Error");
            res.send("OK");
        }
    );
});

// ==========================================
// PANEL ADMIN — DOCENTES
// ==========================================

app.get("/docentes", requireAdmin, (req, res) => {
    db.query(
        "SELECT id, nombre, username, estado FROM usuarios WHERE rol = 'docente' ORDER BY nombre",
        (err, result) => {
            if (err) return res.status(500).send("Error");
            res.json(result);
        }
    );
});

// ==========================================
// HORARIOS
// ==========================================

app.post("/horarios", requireAdmin, (req, res) => {
    const { docente_id, materia_id, curso_id, colegio_id, dia, hora_inicio, hora_fin } = req.body;
    const sql = `
        INSERT INTO horarios (docente_id, materia_id, curso_id, colegio_id, dia, hora_inicio, hora_fin)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE docente_id = VALUES(docente_id), materia_id = VALUES(materia_id)
    `;
    db.query(sql, [docente_id, materia_id, curso_id, colegio_id, dia, hora_inicio, hora_fin], (err) => {
        if (err) return res.status(500).send("Error");
        res.send("OK");
    });
});

app.get("/horarios", requireAuth, (req, res) => {
    const sql = `
        SELECT h.*, u.nombre as docente_nombre, m.nombre as materia_nombre,
               c.anio, c.division, c.turno
        FROM horarios h
        JOIN usuarios u ON u.id = h.docente_id
        JOIN materias m ON m.id = h.materia_id
        JOIN cursos c ON c.id = h.curso_id
        ORDER BY h.dia, h.hora_inicio
    `;
    db.query(sql, (err, result) => {
        if (err) return res.status(500).send("Error");
        res.json(result);
    });
});

app.delete("/horarios", requireAdmin, (req, res) => {
    db.query("DELETE FROM horarios", (err) => {
        if (err) return res.status(500).send("Error");
        res.send("OK");
    });
});

app.get("/horarios/por-curso", requireAuth, async (req, res) => {
    const sql = `
        SELECT h.dia, h.hora_inicio, h.hora_fin,
               u.nombre as docente_nombre,
               m.nombre as materia_nombre,
               c.id as curso_id, c.anio, c.division, c.turno, c.orientacion
        FROM horarios h
        JOIN usuarios u ON u.id = h.docente_id
        JOIN materias m ON m.id = h.materia_id
        JOIN cursos c ON c.id = h.curso_id
        ORDER BY c.anio, c.division, h.dia, h.hora_inicio
    `;
    const rows = await query(sql, []);
    const resultado = {};
    rows.forEach(r => {
        const key = `${r.anio}° ${r.division} — ${r.turno}${r.orientacion ? ' · ' + r.orientacion : ''}`;
        if (!resultado[key]) resultado[key] = [];
        resultado[key].push(r);
    });
    res.json(resultado);
});

app.get("/horarios/por-docente", requireAuth, async (req, res) => {
    const sql = `
        SELECT h.dia, h.hora_inicio, h.hora_fin,
               u.nombre as docente_nombre, u.id as docente_id,
               m.nombre as materia_nombre,
               c.anio, c.division, c.turno
        FROM horarios h
        JOIN usuarios u ON u.id = h.docente_id
        JOIN materias m ON m.id = h.materia_id
        JOIN cursos c ON c.id = h.curso_id
        ORDER BY u.nombre, h.dia, h.hora_inicio
    `;
    const rows = await query(sql, []);
    const resultado = {};
    rows.forEach(r => {
        if (!resultado[r.docente_nombre]) resultado[r.docente_nombre] = [];
        resultado[r.docente_nombre].push(r);
    });
    res.json(resultado);
});

// ==========================================
// ALGORITMO DE GENERACIÓN DE HORARIOS
// ==========================================

app.post("/generar-horarios", requireAdmin, async (req, res) => {
    try {
        await query("DELETE FROM horarios", []);

        const docentes = await query("SELECT id, nombre FROM usuarios WHERE rol = 'docente'", []);

        const datosDocentes = await Promise.all(docentes.map(async (doc) => {
            const disponibilidad = await query("SELECT dia, hora_inicio FROM disponibilidad WHERE usuario_id = ?", [doc.id]);
            const otrasEscuelas = await query("SELECT dia, hora_inicio, hora_fin FROM otras_escuelas WHERE docente_id = ?", [doc.id]);
            const materias = await query(
                "SELECT m.id, m.nombre, m.horas_semanales FROM docente_materia dm JOIN materias m ON m.id = dm.materia_id WHERE dm.docente_id = ?", [doc.id]
            );
            const cursos = await query(
                "SELECT c.id, c.anio, c.division, c.turno FROM docente_curso dc JOIN cursos c ON c.id = dc.curso_id WHERE dc.docente_id = ?", [doc.id]
            );
            return { ...doc, disponibilidad, otrasEscuelas, materias, cursos };
        }));

        const HORAS = ["07:30","08:30","09:30","10:30","11:30","12:30","13:30","14:30","15:30","16:30","17:30"];
        const DIAS = ["lunes","martes","miércoles","jueves","viernes"];

        const ocupadoDocente = {};
        const ocupadoCurso = {};

        function estaLibreDocente(id, dia, hora) { return !ocupadoDocente[id]?.[dia]?.[hora]; }
        function estaLibreCurso(id, dia, hora) { return !ocupadoCurso[id]?.[dia]?.[hora]; }

        function ocupar(docenteId, cursoId, dia, hora) {
            if (!ocupadoDocente[docenteId]) ocupadoDocente[docenteId] = {};
            if (!ocupadoDocente[docenteId][dia]) ocupadoDocente[docenteId][dia] = {};
            ocupadoDocente[docenteId][dia][hora] = true;
            if (!ocupadoCurso[cursoId]) ocupadoCurso[cursoId] = {};
            if (!ocupadoCurso[cursoId][dia]) ocupadoCurso[cursoId][dia] = {};
            ocupadoCurso[cursoId][dia][hora] = true;
        }

        function bloqueadoPorOtraEscuela(docente, dia, hora) {
            return docente.otrasEscuelas.some(b => {
                if (b.dia !== dia) return false;
                return hora >= b.hora_inicio.slice(0, 5) && hora < b.hora_fin.slice(0, 5);
            });
        }

        function docenteDisponible(docente, dia, hora) {
            return (
                docente.disponibilidad.some(d => d.dia === dia && d.hora_inicio.slice(0, 5) === hora) &&
                !bloqueadoPorOtraEscuela(docente, dia, hora) &&
                estaLibreDocente(docente.id, dia, hora)
            );
        }

        const asignaciones = [];

        for (const docente of datosDocentes) {
            for (const materia of docente.materias) {
                for (const curso of docente.cursos) {
                    let asignadas = 0;
                    for (const dia of DIAS) {
                        if (asignadas >= materia.horas_semanales) break;
                        for (const hora of HORAS) {
                            if (asignadas >= materia.horas_semanales) break;
                            if (docenteDisponible(docente, dia, hora) && estaLibreCurso(curso.id, dia, hora)) {
                                const hFin = `${String(parseInt(hora.split(":")[0]) + 1).padStart(2,"0")}:${hora.split(":")[1]}:00`;
                                ocupar(docente.id, curso.id, dia, hora);
                                asignadas++;
                                asignaciones.push([docente.id, materia.id, curso.id, 1, dia, hora + ":00", hFin]);
                            }
                        }
                    }
                }
            }
        }

        if (asignaciones.length > 0) {
            await query("INSERT INTO horarios (docente_id, materia_id, curso_id, colegio_id, dia, hora_inicio, hora_fin) VALUES ?", [asignaciones]);
        }

        res.json({ ok: true, mensaje: "Horarios generados correctamente", total: asignaciones.length });
    } catch (err) {
        console.log(err);
        res.status(500).send("Error al generar horarios");
    }
});

// ==========================================
// SERVIDOR — SIEMPRE AL FINAL
// ==========================================

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Servidor corriendo en http://localhost:${PORT} 🚀`);
});
const express = require("express");
const bodyParser = require("body-parser");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const fs = require("fs").promises;

const app = express();
const PORT = 3000;

const JWT_SECRET = "f8a9s7d6f5g4h3j2k2006";

app.use(bodyParser.json());

async function leerJSON(ruta) {
  try {
    const data = await fs.readFile(ruta, "utf8");
    return JSON.parse(data || "[]");
  } catch (err) {
    if (err.code === "ENOENT") {
      await fs.writeFile(ruta, "[]");
      return [];
    }
    throw err;
  }
}

async function guardarJSON(ruta, contenido) {
  await fs.writeFile(ruta, JSON.stringify(contenido, null, 2));
}

function auth(req, res, next) {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).json({ message: "Falta token" });

  const token = header.split(" ")[1]; 
  if (!token) return res.status(401).json({ message: "Token inválido" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ message: "Token no válido o expirado" });
  }
}

//post para registrar usuarios

app.post("/register", async (req, res, next) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: "username y password son requeridos" });
    }

    const users = await leerJSON("./users.json");

    const existe = users.find((u) => u.username === username);
    if (existe) return res.status(409).json({ message: "Usuario ya existe" });

    const hash = await bcrypt.hash(password, 10);

    const nuevoUser = {
      id: Date.now(),
      username,
      password: hash,
    };

    users.push(nuevoUser);
    await guardarJSON("./users.json", users);

    res.status(201).json({ message: "Usuario registrado correctamente" });
  } catch (err) {
    next(err);
  }
});

//post para el login de usuarios

app.post("/login", async (req, res, next) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: "username y password son requeridos" });
    }

    const users = await leerJSON("./users.json");
    const user = users.find((u) => u.username === username);

    if (!user) return res.status(401).json({ message: "Credenciales inválidas" });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ message: "Credenciales inválidas" });

    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({ message: "Login correcto", token });
  } catch (err) {
    next(err);
  }
});

//ver tareas

app.get("/tareas", auth, async (req, res, next) => {
  try {
    const tareas = await leerJSON("./tareas.json");
    res.json(tareas);
  } catch (err) {
    next(err);
  }
});

//subir tareas

app.post("/tareas", auth, async (req, res, next) => {
  try {
    const { titulo, descripcion } = req.body;

    if (!titulo || !descripcion) {
      return res
        .status(400)
        .json({ message: "titulo y descripcion son requeridos" });
    }

    const tareas = await leerJSON("./tareas.json");

    const nueva = {
      id: Date.now(),
      titulo,
      descripcion,
      creadaPor: req.user.username,
      createdAt: new Date().toISOString(),
    };

    tareas.push(nueva);
    await guardarJSON("./tareas.json", tareas);

    res.status(201).json({ message: "Tarea creada", tarea: nueva });
  } catch (err) {
    next(err);
  }
});

//actualizar tareas

app.put("/tareas/:id", auth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const { titulo, descripcion } = req.body;

    const tareas = await leerJSON("./tareas.json");
    const index = tareas.findIndex((t) => t.id === id);

    if (index === -1) return res.status(404).json({ message: "Tarea no encontrada" });

    if (titulo) tareas[index].titulo = titulo;
    if (descripcion) tareas[index].descripcion = descripcion;

    tareas[index].updatedAt = new Date().toISOString();

    await guardarJSON("./tareas.json", tareas);

    res.json({ message: "Tarea actualizada", tarea: tareas[index] });
  } catch (err) {
    next(err);
  }
});

//eliminar tareas

app.delete("/tareas/:id", auth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    const tareas = await leerJSON("./tareas.json");
    const index = tareas.findIndex((t) => t.id === id);

    if (index === -1) return res.status(404).json({ message: "Tarea no encontrada" });

    const eliminada = tareas.splice(index, 1)[0];
    await guardarJSON("./tareas.json", tareas);

    res.json({ message: "Tarea eliminada", tarea: eliminada });
  } catch (err) {
    next(err);
  }
});

//errores y port

app.use((req, res) => {
  res.status(404).json({ message: "Ruta no encontrada" });
});

app.use((err, req, res, next) => {
  console.error(err.stack || err);
  res.status(500).json({ message: "Error en el servidor" });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en el puerto ${PORT}`);
});
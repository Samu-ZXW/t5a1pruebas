const express = require('express')
const sqlite3 = require('sqlite3').verbose()
const jwt = require('jsonwebtoken')
const bcrypt = require('bcrypt')
require('dotenv').config()

// LIBRERÍAS DE SEGURIDAD (U3A1)
const cors = require('cors')
const rateLimit = require('express-rate-limit')
const timeout = require('connect-timeout')
const xss = require('xss-clean')

const { verificarToken, requerirRol } = require('./middlewares/auth')

const app = express()

// Necesario en Render para que express-rate-limit lea correctamente las cabeceras del proxy
app.set('trust proxy', 1)

// 1. Habilita CORS para aceptar tráfico desde localhost y el dominio desplegado en Render
app.use(cors({
    origin: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']
}))

// 2. Habilita un timeout de 5 segundos de espera
app.use(timeout('5s'))
app.use((req, res, next) => {
    if (!req.timedout) next()
})

// 3. Limita la cantidad de entradas a solo 10 durante 5 minutos
const limiter = rateLimit({
    windowMs: 5 * 60 * 1000, // 5 minutos
    max: 10, // Límite de 10 peticiones
    message: { error: "Has excedido el límite de 10 peticiones. Espera 5 minutos." }
})
app.use(limiter)

// Parsea el JSON entrante
app.use(express.json())

// 4. Filtra las entradas desde el backend (evita inyección de scripts/XSS)
app.use(xss())

app.use(express.static('public'))

const puerto = process.env.PORT || 3000

// Conexión a SQLite: usa memoria en pruebas (CI) y archivo local en producción/Render
const dbRuta = process.env.NODE_ENV === 'test' ? ':memory:' : './clinica.db'

const db = new sqlite3.Database(dbRuta, function (err) {
    if (err) {
        return console.error("Error al conectar a la base de datos:", err.message)
    }
    db.serialize(() => {
        db.run(`CREATE TABLE IF NOT EXISTS usuarios (id INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT, username TEXT UNIQUE, password_hash TEXT, rol TEXT)`)
        db.run(`CREATE TABLE IF NOT EXISTS citas (id INTEGER PRIMARY KEY AUTOINCREMENT, nss TEXT, curp TEXT, nombre_paciente TEXT, telefono TEXT, sintomas TEXT, medico_id INTEGER, fecha_hora TEXT, estado TEXT)`)

        // Crea usuarios iniciales si la base de datos en Render está vacía
        if (process.env.NODE_ENV !== 'test') {
            db.get(`SELECT COUNT(*) AS total FROM usuarios`, [], function (err, row) {
                if (!err && row && row.total === 0) {
                    bcrypt.hash('admin123', 10, function (err, adminHash) {
                        if (!err) {
                            db.run(`INSERT INTO usuarios (nombre, username, password_hash, rol) VALUES (?, ?, ?, ?)`, ['Administrador Principal', 'admin', adminHash, 'ADMIN'])
                        }
                    })
                    bcrypt.hash('medico123', 10, function (err, medicoHash) {
                        if (!err) {
                            db.run(`INSERT INTO usuarios (nombre, username, password_hash, rol) VALUES (?, ?, ?, ?)`, ['Dr. Gregory House', 'medico1', medicoHash, 'MEDICO'])
                        }
                    })
                }
            })
        }
    })
    if (process.env.NODE_ENV !== 'test') {
        console.log("Conectado a la base de datos SQLite.")
    }
})

// MÓDULO DE AUTENTICACIÓN
app.post('/api/auth/login', function (req, res) {
    const { username, password } = req.body

    db.get(`SELECT * FROM usuarios WHERE username = ?`, [username], function (err, usuario) {
        if (err) return res.status(500).send({ "error": "Error en el servidor" })
        if (!usuario) return res.status(401).send({ "error": "Credenciales inválidas" })

        bcrypt.compare(password, usuario.password_hash, function (err, sonIguales) {
            if (err || !sonIguales) return res.status(401).send({ "error": "Credenciales inválidas" })

            const tokenPayload = { id: usuario.id, username: usuario.username, rol: usuario.rol }
            const token = jwt.sign(tokenPayload, process.env.JWT_SECRET || 'ClaveSecretaTemporal123', { expiresIn: '30m' })

            res.send({ "mensaje": "Autenticación exitosa", "token": token, "rol": usuario.rol })
        })
    })
})

// MÓDULO DE PACIENTES
app.get('/api/medicos', function (req, res) {
    db.all(`SELECT id, nombre FROM usuarios WHERE rol = 'MEDICO'`, [], function (err, rows) {
        if (err) return res.status(500).send({ "error": "Error al consultar los médicos" })
        res.send(rows)
    })
})

// Agendamiento en bloques de 1 hora
app.post('/api/citas', function (req, res) {
    const { nss, curp, nombre_paciente, telefono, sintomas, medico_id } = req.body

    if (!nss || !curp || !nombre_paciente || !telefono || !sintomas || !medico_id) {
        return res.status(400).send({ "error": "Faltan campos obligatorios" })
    }

    const consultaUltima = `SELECT fecha_hora FROM citas WHERE medico_id = ? ORDER BY fecha_hora DESC LIMIT 1`

    db.get(consultaUltima, [medico_id], function (err, row) {
        if (err) return res.status(500).send({ "error": "Error al consultar disponibilidad" })

        let fechaHoraAsignada = new Date()
        fechaHoraAsignada.setMinutes(0, 0, 0)
        fechaHoraAsignada.setHours(fechaHoraAsignada.getHours() + 1)

        if (row && row.fecha_hora) {
            const ultimaCita = new Date(row.fecha_hora)
            if (ultimaCita >= fechaHoraAsignada) {
                ultimaCita.setHours(ultimaCita.getHours() + 1)
                fechaHoraAsignada = ultimaCita
            }
        }

        const fechaHoraTexto = fechaHoraAsignada.toISOString()
        const consultaInsert = `INSERT INTO citas (nss, curp, nombre_paciente, telefono, sintomas, medico_id, fecha_hora, estado) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDIENTE')`

        db.run(consultaInsert, [nss, curp, nombre_paciente, telefono, sintomas, medico_id, fechaHoraTexto], function (err) {
            if (err) return res.status(500).send({ "error": "Error al guardar la cita" })
            
            res.status(201).send({
                "mensaje": "Cita agendada correctamente",
                "idCita": this.lastID,
                "fechaHora": fechaHoraTexto
            })
        })
    })
})

// MÓDULO DE MÉDICOS
app.get('/api/medicos/citas', verificarToken, requerirRol('MEDICO'), function (req, res) {
    const consulta = `SELECT * FROM citas WHERE medico_id = ? AND estado = 'PENDIENTE'`
    db.all(consulta, [req.usuario.id], function (err, rows) {
        if (err) return res.status(500).send({ "error": "Error al consultar las citas" })
        res.send({ "citasPendientes": rows })
    })
})

app.patch('/api/medicos/citas/:id', verificarToken, requerirRol('MEDICO'), function (req, res) {
    const consulta = `UPDATE citas SET estado = 'COMPLETADA' WHERE id = ?`
    db.run(consulta, [req.params.id], function (err) {
        if (err) return res.status(500).send({ "error": "Error al actualizar la cita" })
        if (this.changes === 0) return res.status(404).send({ "error": "Cita no encontrada" })
        res.send({ "mensaje": "Cita completada y retirada de la cola" })
    })
})

// MÓDULO DE ADMINISTRADOR (Usuarios y CRUD Citas)
app.post('/api/admin/usuarios', verificarToken, requerirRol('ADMIN'), function (req, res) {
    const { nombre, username, password, rol } = req.body

    if (!nombre || !username || !password || !rol) {
        return res.status(400).send({ "error": "Faltan campos obligatorios" })
    }

    bcrypt.hash(password, 10, function (err, hash) {
        if (err) return res.status(500).send({ "error": "Error de seguridad" })

        const consulta = `INSERT INTO usuarios (nombre, username, password_hash, rol) VALUES (?, ?, ?, ?)`
        db.run(consulta, [nombre, username, hash, rol], function (err) {
            if (err) return res.status(500).send({ "error": "El usuario ya existe o error en BD" })
            res.status(201).send({ "mensaje": "Usuario registrado", "idUsuario": this.lastID })
        })
    })
})

app.get('/api/admin/usuarios', verificarToken, requerirRol('ADMIN'), function (req, res) {
    db.all(`SELECT id, nombre, username, rol FROM usuarios`, [], function (err, rows) {
        if (err) return res.status(500).send({ "error": "Error al consultar los usuarios" })
        res.send({ "usuarios": rows })
    })
})

app.get('/api/admin/citas', verificarToken, requerirRol('ADMIN'), function (req, res) {
    db.all(`SELECT * FROM citas`, [], function (err, rows) {
        if (err) return res.status(500).send({ "error": "Error al consultar las citas" })
        res.send({ "citasTotales": rows })
    })
})

app.put('/api/admin/citas/:id', verificarToken, requerirRol('ADMIN'), function (req, res) {
    const { nss, curp, nombre_paciente, telefono, sintomas, medico_id, fecha_hora, estado } = req.body
    const consulta = `UPDATE citas SET nss = ?, curp = ?, nombre_paciente = ?, telefono = ?, sintomas = ?, medico_id = ?, fecha_hora = ?, estado = ? WHERE id = ?`
    
    db.run(consulta, [nss, curp, nombre_paciente, telefono, sintomas, medico_id, fecha_hora, estado, req.params.id], function (err) {
        if (err) return res.status(500).send({ "error": "Error al actualizar la cita" })
        if (this.changes === 0) return res.status(404).send({ "error": "Cita no encontrada" })
        res.send({ "mensaje": "Cita modificada correctamente" })
    })
})

app.delete('/api/admin/citas/:id', verificarToken, requerirRol('ADMIN'), function (req, res) {
    db.run(`DELETE FROM citas WHERE id = ?`, [req.params.id], function (err) {
        if (err) return res.status(500).send({ "error": "Error al eliminar la cita" })
        if (this.changes === 0) return res.status(404).send({ "error": "Cita no encontrada" })
        res.send({ "mensaje": "Cita eliminada correctamente" })
    })
})

// Inicia el servidor solo si no se está ejecutando desde Jest
if (require.main === module) {
    app.listen(puerto, function () {
        console.log("Escuchando en el puerto", puerto)
    })
}

module.exports = app
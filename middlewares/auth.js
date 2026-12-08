const jwt = require('jsonwebtoken')

function verificarToken(req, res, next) {
    const authHeader = req.headers['authorization']
    
    if (!authHeader) {
        return res.status(401).send({ "error": "Token no proporcionado" })
    }

    const token = authHeader.split(' ')[1]

    if (!token) {
        return res.status(401).send({ "error": "Token inválido" })
    }

    jwt.verify(token, process.env.JWT_SECRET || 'ClaveSecretaTemporal123', function (err, decoded) {
        if (err) {
            return res.status(403).send({ "error": "Token expirado o no válido" })
        }

        req.usuario = decoded
        next()
    })
}

function requerirRol(rolRequerido) {
    return function (req, res, next) {
        console.log("Usuario intentando acceder:", req.usuario); // <-- Agrega esto
        console.log("Rol requerido:", rolRequerido);             // <-- Agrega esto

        if (!req.usuario || req.usuario.rol !== rolRequerido) {
            return res.status(403).send({ "error": "Acceso denegado: No tienes los privilegios necesarios" })
        }
        next()
    }
}

module.exports = {
    verificarToken,
    requerirRol
}
process.env.NODE_ENV = 'test'

const request = require('supertest')
const app = require('./index')

describe('Pruebas unitarias - API Clínica Sanitas', () => {
    it('GET /api/medicos debería responder con código 200 y un arreglo', async () => {
        const res = await request(app)
            .get('/api/medicos')
            .set('Origin', 'http://localhost:3000')

        expect(res.statusCode).toBe(200)
        expect(Array.isArray(res.body)).toBe(true)
    })

    it('POST /api/citas debería rechazar peticiones sin campos obligatorios (400)', async () => {
        const res = await request(app)
            .post('/api/citas')
            .set('Origin', 'http://localhost:3000')
            .send({ nombre_paciente: 'Juan Pérez' })

        expect(res.statusCode).toBe(400)
        expect(res.body).toHaveProperty('error')
    })

    it('POST /api/auth/login debería rechazar credenciales inexistentes (401)', async () => {
        const res = await request(app)
            .post('/api/auth/login')
            .set('Origin', 'http://localhost:3000')
            .send({ username: 'noexiste', password: '123' })

        expect(res.statusCode).toBe(401)
        expect(res.body.error).toBe('Credenciales inválidas')
    })
})
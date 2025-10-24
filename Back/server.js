const express = require('express');
const multer = require('multer');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const { MongoClient, ObjectId } = require('mongodb'); 
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

async function startServer() {
    const uri = process.env.MONGO_URI;
    if (!uri) {
        console.error("🚨 MONGO_URI not found in .env file. Please add it.");
        process.exit(1);
    }
    const client = new MongoClient(uri);

    try {
        await client.connect();
        await client.db("admin").command({ ping: 1 });
        console.log("✅ Successfully connected to MongoDB!");

        const db = client.db("InfraSmartDB");
        const usersCollection = db.collection("users");
        const serviceOrdersCollection = db.collection("service_orders");

        const app = express();
        const port = process.env.PORT || 3000;

        app.use(cors());
        app.use(express.json());
        app.use(express.urlencoded({ extended: true }));

        const uploadDir = 'uploads';
        if (!fs.existsSync(uploadDir)) {
            fs.mkdirSync(uploadDir);
        }
        app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

        const storage = multer.diskStorage({
            destination: (req, file, cb) => cb(null, 'uploads/'),
            filename: (req, file, cb) => {
                const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
                cb(null, uniqueSuffix + '-' + file.originalname);
            }
        });
        const upload = multer({ storage: storage });

        // ===================================================
        // ROTAS DE AUTENTICAÇÃO
        // ===================================================
        app.post('/api/auth/register', async (req, res) => {
            try {
                const { email, password, role } = req.body;
                if (!email || !password || !role) return res.status(400).json({ message: "Todos os campos são obrigatórios." });
                const existingUser = await usersCollection.findOne({ email });
                if (existingUser) return res.status(409).json({ message: "Este e-mail já está em uso." });
                const salt = await bcrypt.genSalt(10);
                const hashedPassword = await bcrypt.hash(password, salt);
                const result = await usersCollection.insertOne({ email, password: hashedPassword, role, createdAt: new Date() });
                res.status(201).json({ message: "Usuário cadastrado com sucesso!", userId: result.insertedId });
            } catch (error) {
                res.status(500).json({ message: "Erro interno do servidor." });
            }
        });

        app.post('/api/auth/login', async (req, res) => {
            try {
                const { email, password } = req.body;
                const user = await usersCollection.findOne({ email });
                if (!user) return res.status(401).json({ message: "Credenciais inválidas." });
                const isMatch = await bcrypt.compare(password, user.password);
                if (!isMatch) return res.status(401).json({ message: "Credenciais inválidas." });
                const payload = { user: { id: user._id, email: user.email, role: user.role } };
                jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '8h' }, (err, token) => {
                    if (err) throw err;
                    res.json({ token });
                });
            } catch (error) {
                res.status(500).json({ message: "Erro interno do servidor." });
            }
        });

        // ===================================================
        // MIDDLEWARE DE AUTENTICAÇÃO
        // ===================================================
        const authMiddleware = (req, res, next) => {
            const authHeader = req.header('Authorization');
            if (!authHeader || !authHeader.startsWith('Bearer ')) {
                return res.status(401).json({ message: 'Acesso negado. Token no formato "Bearer" não fornecido.' });
            }
            try {
                const token = authHeader.split(' ')[1];
                const decoded = jwt.verify(token, process.env.JWT_SECRET);
                req.user = decoded.user;
                next();
            } catch (error) {
                res.status(401).json({ message: 'Token inválido.' });
            }
        };

        // ===================================================
        // ROTAS DE ORDEM DE SERVIÇO
        // ===================================================
        app.get('/api/os', authMiddleware, async (req, res) => {
            try {
                let query = {};
                if (req.user.role === 'Analista') {
                    // **PONTO DE ATENÇÃO**: Convertendo o ID de string para ObjectId
                    query = { responsavelId: new ObjectId(req.user.id) };
                }
                const serviceOrders = await serviceOrdersCollection.find(query).toArray();
                res.json(serviceOrders);
            } catch (error) {
                console.error("Erro ao buscar ordens de serviço:", error);
                res.status(500).json({ message: "Erro interno do servidor." });
            }
        });

        app.post('/api/os/create', authMiddleware, upload.array('arquivos', 12), async (req, res) => {
            try {
                const serviceOrderData = req.body;
                const filePaths = req.files.map(f => f.path);
                const result = await serviceOrdersCollection.insertOne({
                    ...serviceOrderData,
                    files: filePaths,
                    createdBy: new ObjectId(req.user.id), // Salva o ID como ObjectId
                    createdAt: new Date()
                });
                res.status(201).json({ message: "Ordem de Serviço criada com sucesso!", insertedId: result.insertedId });
            } catch (error) {
                console.error("Failed to create service order:", error);
                res.status(500).json({ message: "Error saving to database" });
            }
        });

        app.get('/', (req, res) => {
            res.send('Server is running!');
        });

        app.listen(port, () => {
            console.log(`🚀 Back-end rodando em http://localhost:${port}`);
        });

    //  Fechamento do try...catch principal =====
    } catch (err) {
        console.error("Failed to connect to MongoDB or start server", err);
        process.exit(1);
    }
}
startServer();
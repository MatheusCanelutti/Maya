const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
require('dotenv').config();

const app = express();
app.use(express.json());

// Conexão com MySQL
const db = mysql.createConnection(process.env.MYSQL_URL);

db.connect((err) => {
  if (err) {
    console.error('Erro ao conectar no banco:', err);
    process.exit(1);
  }
  console.log('✅ Banco de dados conectado!');
});

// ── CADASTRO ──────────────────────────────────────
app.post('/cadastro', async (req, res) => {
  const { nome, email, senha } = req.body;

  if (!nome || !email || !senha)
    return res.status(400).json({ erro: 'Preencha todos os campos' });

  try {
    const hash = await bcrypt.hash(senha, 10);
    db.query(
      'INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)',
      [nome, email, hash],
      (err) => {
        if (err) {
          if (err.code === 'ER_DUP_ENTRY')
            return res.status(409).json({ erro: 'E-mail já cadastrado' });
          return res.status(500).json({ erro: 'Erro no servidor' });
        }
        res.status(201).json({ mensagem: 'Usuário cadastrado com sucesso!' });
      }
    );
  } catch {
    res.status(500).json({ erro: 'Erro ao processar senha' });
  }
});

// ── LOGIN ─────────────────────────────────────────
app.post('/login', (req, res) => {
  const { email, senha } = req.body;

  if (!email || !senha)
    return res.status(400).json({ erro: 'Preencha todos os campos' });

  db.query(
    'SELECT * FROM usuarios WHERE email = ?',
    [email],
    async (err, results) => {
      if (err) return res.status(500).json({ erro: 'Erro no servidor' });
      if (results.length === 0)
        return res.status(401).json({ erro: 'E-mail não encontrado' });

      const usuario = results[0];
      const senhaCorreta = await bcrypt.compare(senha, usuario.senha);

      if (!senhaCorreta)
        return res.status(401).json({ erro: 'Senha incorreta' });

      res.json({
        mensagem: 'Login realizado com sucesso!',
        usuario: { id: usuario.id, nome: usuario.nome, email: usuario.email }
      });
    }
  );
});

// ── START ─────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Servidor rodando na porta ${PORT}`));
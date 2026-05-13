const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';

// =====================
// IN-MEMORY DATABASE
// =====================
let users = [];
let quizzes = [];
let results = [];
let userIdCounter = 1;
let quizIdCounter = 1;
let resultIdCounter = 1;

// =====================
// MIDDLEWARE
// =====================

// Verify JWT Token
const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token)
    return res.status(401).json({ error: 'Access denied. No token provided.' });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(400).json({ error: 'Invalid token.' });
  }
};

// Check if Admin
const requireAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required.' });
  }
  next();
};

// =====================
// AUTH ROUTES
// =====================

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, role } = req.body;

    if (!username || !email || !password) {
      return res
        .status(400)
        .json({ error: 'Username, email, and password are required.' });
    }

    if (users.find((u) => u.email === email)) {
      return res.status(400).json({ error: 'Email already registered.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: userIdCounter++,
      username,
      email,
      password: hashedPassword,
      role: role === 'admin' ? 'admin' : 'user',
      createdAt: new Date().toISOString(),
    };

    users.push(newUser);

    const token = jwt.sign(
      { id: newUser.id, username: newUser.username, role: newUser.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'User registered successfully.',
      token,
      user: {
        id: newUser.id,
        username: newUser.username,
        email: newUser.email,
        role: newUser.role,
      },
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res
        .status(400)
        .json({ error: 'Email and password are required.' });
    }

    const user = users.find((u) => u.email === email);
    if (!user) return res.status(400).json({ error: 'Invalid credentials.' });

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword)
      return res.status(400).json({ error: 'Invalid credentials.' });

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      message: 'Login successful.',
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error during login.' });
  }
});

// GET /api/auth/me - Get current user
app.get('/api/auth/me', authenticate, (req, res) => {
  const user = users.find((u) => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
  });
});

// =====================
// QUIZ ROUTES (ADMIN ONLY)
// =====================

// POST /api/quizzes - Create a new quiz
app.post('/api/quizzes', authenticate, requireAdmin, (req, res) => {
  try {
    const { title, description, category, questions, timeLimit } = req.body;

    if (
      !title ||
      !questions ||
      !Array.isArray(questions) ||
      questions.length === 0
    ) {
      return res
        .status(400)
        .json({ error: 'Title and at least one question are required.' });
    }

    // Validate questions
    for (const q of questions) {
      if (
        !q.questionText ||
        !Array.isArray(q.options) ||
        q.options.length < 2
      ) {
        return res
          .status(400)
          .json({ error: 'Each question needs text and at least 2 options.' });
      }
      if (
        typeof q.correctAnswerIndex !== 'number' ||
        q.correctAnswerIndex < 0 ||
        q.correctAnswerIndex >= q.options.length
      ) {
        return res
          .status(400)
          .json({ error: 'Each question needs a valid correct answer index.' });
      }
    }

    const newQuiz = {
      id: quizIdCounter++,
      title,
      description: description || '',
      category: category || 'General',
      questions: questions.map((q, idx) => ({
        id: idx + 1,
        questionText: q.questionText,
        options: q.options,
        correctAnswerIndex: q.correctAnswerIndex,
      })),
      timeLimit: timeLimit || 10,
      createdBy: req.user.id,
      createdAt: new Date().toISOString(),
    };

    quizzes.push(newQuiz);
    res
      .status(201)
      .json({ message: 'Quiz created successfully.', quiz: newQuiz });
  } catch (error) {
    res.status(500).json({ error: 'Server error creating quiz.' });
  }
});

// GET /api/quizzes/admin - Get all quizzes (admin view)
app.get('/api/quizzes/admin', authenticate, requireAdmin, (req, res) => {
  res.json(quizzes);
});

// PUT /api/quizzes/:id - Update a quiz
app.put('/api/quizzes/:id', authenticate, requireAdmin, (req, res) => {
  try {
    const quizId = parseInt(req.params.id);
    const quiz = quizzes.find((q) => q.id === quizId);

    if (!quiz) return res.status(404).json({ error: 'Quiz not found.' });

    const { title, description, category, questions, timeLimit } = req.body;

    if (title) quiz.title = title;
    if (description !== undefined) quiz.description = description;
    if (category) quiz.category = category;
    if (timeLimit) quiz.timeLimit = timeLimit;
    if (questions && Array.isArray(questions)) {
      quiz.questions = questions.map((q, idx) => ({
        id: idx + 1,
        questionText: q.questionText,
        options: q.options,
        correctAnswerIndex: q.correctAnswerIndex,
      }));
    }

    res.json({ message: 'Quiz updated successfully.', quiz });
  } catch (error) {
    res.status(500).json({ error: 'Server error updating quiz.' });
  }
});

// DELETE /api/quizzes/:id - Delete a quiz
app.delete('/api/quizzes/:id', authenticate, requireAdmin, (req, res) => {
  try {
    const quizId = parseInt(req.params.id);
    const index = quizzes.findIndex((q) => q.id === quizId);

    if (index === -1) return res.status(404).json({ error: 'Quiz not found.' });

    quizzes.splice(index, 1);
    res.json({ message: 'Quiz deleted successfully.' });
  } catch (error) {
    res.status(500).json({ error: 'Server error deleting quiz.' });
  }
});

// =====================
// QUIZ ROUTES (USER)
// =====================

// GET /api/quizzes - Get all quizzes (without answers)
app.get('/api/quizzes', authenticate, (req, res) => {
  const safeQuizzes = quizzes.map((q) => ({
    id: q.id,
    title: q.title,
    description: q.description,
    category: q.category,
    questionCount: q.questions.length,
    timeLimit: q.timeLimit,
    createdAt: q.createdAt,
  }));
  res.json(safeQuizzes);
});

// GET /api/quizzes/:id - Get single quiz for taking (without correct answers)
app.get('/api/quizzes/:id', authenticate, (req, res) => {
  try {
    const quizId = parseInt(req.params.id);
    const quiz = quizzes.find((q) => q.id === quizId);

    if (!quiz) return res.status(404).json({ error: 'Quiz not found.' });

    const safeQuiz = {
      id: quiz.id,
      title: quiz.title,
      description: quiz.description,
      category: quiz.category,
      timeLimit: quiz.timeLimit,
      questions: quiz.questions.map((q) => ({
        id: q.id,
        questionText: q.questionText,
        options: q.options,
      })),
    };

    res.json(safeQuiz);
  } catch (error) {
    res.status(500).json({ error: 'Server error fetching quiz.' });
  }
});

// POST /api/quizzes/:id/submit - Submit quiz answers
app.post('/api/quizzes/:id/submit', authenticate, (req, res) => {
  try {
    const quizId = parseInt(req.params.id);
    const quiz = quizzes.find((q) => q.id === quizId);

    if (!quiz) return res.status(404).json({ error: 'Quiz not found.' });

    const { answers } = req.body;
    if (!answers || !Array.isArray(answers)) {
      return res.status(400).json({ error: 'Answers array is required.' });
    }

    let score = 0;
    const detailedResults = quiz.questions.map((q, idx) => {
      const userAnswer = answers.find((a) => a.questionId === q.id);
      const isCorrect =
        userAnswer && userAnswer.selectedIndex === q.correctAnswerIndex;
      if (isCorrect) score++;

      return {
        questionId: q.id,
        questionText: q.questionText,
        selectedIndex: userAnswer ? userAnswer.selectedIndex : null,
        correctIndex: q.correctAnswerIndex,
        isCorrect,
      };
    });

    const result = {
      id: resultIdCounter++,
      userId: req.user.id,
      username: req.user.username,
      quizId: quiz.id,
      quizTitle: quiz.title,
      score,
      totalQuestions: quiz.questions.length,
      percentage: Math.round((score / quiz.questions.length) * 100),
      details: detailedResults,
      submittedAt: new Date().toISOString(),
    };

    results.push(result);

    res.json({
      message: 'Quiz submitted successfully.',
      result: {
        score,
        totalQuestions: quiz.questions.length,
        percentage: result.percentage,
        passed: result.percentage >= 60,
      },
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error submitting quiz.' });
  }
});

// =====================
// RESULTS ROUTES
// =====================

// GET /api/results - Admin: Get all results
app.get('/api/results', authenticate, requireAdmin, (req, res) => {
  res.json(results);
});

// GET /api/results/my - User: Get my results
app.get('/api/results/my', authenticate, (req, res) => {
  const myResults = results.filter((r) => r.userId === req.user.id);
  res.json(myResults);
});

// GET /api/leaderboard - Get leaderboard (top scores)
app.get('/api/leaderboard', authenticate, (req, res) => {
  const leaderboard = results
    .sort(
      (a, b) =>
        b.percentage - a.percentage ||
        new Date(b.submittedAt) - new Date(a.submittedAt)
    )
    .slice(0, 20)
    .map((r, index) => ({
      rank: index + 1,
      username: r.username,
      quizTitle: r.quizTitle,
      score: r.score,
      totalQuestions: r.totalQuestions,
      percentage: r.percentage,
      submittedAt: r.submittedAt,
    }));
  res.json(leaderboard);
});

// =====================
// START SERVER
// =====================
app.get('/', (req, res) => {
  res.json({
    message: 'Online Quiz API is running.',
    endpoints: {
      auth: ['/api/auth/register', '/api/auth/login', '/api/auth/me'],
      admin: [
        '/api/quizzes (POST)',
        '/api/quizzes/admin (GET)',
        '/api/quizzes/:id (PUT/DELETE)',
        '/api/results (GET)',
      ],
      user: [
        '/api/quizzes (GET)',
        '/api/quizzes/:id (GET)',
        '/api/quizzes/:id/submit (POST)',
        '/api/results/my (GET)',
        '/api/leaderboard (GET)',
      ],
    },
  });
});

app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
});

/**
 * server.js
 * Single-file Blog backend (Users, Posts, Comments)
 *
 * Requires:
 *   npm install express mongoose bcrypt jsonwebtoken dotenv
 *
 * Run:
 *   node server.js
 *
 * Notes:
 * - Create a .env file with MONGODB_URI, JWT_SECRET, PORT (optional)
 * - This is minimal production-minded code but not exhaustive (no rate-limiting, no email verification)
 */

require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

/* ---------- Config ---------- */
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blogapp';
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const PORT = process.env.PORT || 4000;
const SALT_ROUNDS = 10;

/* ---------- DB Connection ---------- */
mongoose.connect(MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => {
    console.error('❌ MongoDB connection error:', err);
    process.exit(1);
  });

/* ---------- Schemas & Models ---------- */
const { Schema } = mongoose;

const UserSchema = new Schema({
  name: { type: String, required: true, trim: true, minlength: 2 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  avatarUrl: { type: String },
  bio: { type: String, maxlength: 500 }
}, { timestamps: true });

const PostSchema = new Schema({
  title: { type: String, required: true, trim: true, maxlength: 300 },
  body: { type: String, required: true },
  author: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  tags: [{ type: String }],
  likes: [{ type: Schema.Types.ObjectId, ref: 'User' }]
}, { timestamps: true });

const CommentSchema = new Schema({
  post: { type: Schema.Types.ObjectId, ref: 'Post', required: true },
  author: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  body: { type: String, required: true, maxlength: 1000 },
  parent: { type: Schema.Types.ObjectId, ref: 'Comment' } // for replies
}, { timestamps: true });

const User = mongoose.model('User', UserSchema);
const Post = mongoose.model('Post', PostSchema);
const Comment = mongoose.model('Comment', CommentSchema);

/* ---------- Helpers ---------- */
function generateToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

async function hashPassword(password) {
  return await bcrypt.hash(password, SALT_ROUNDS);
}

async function comparePassword(password, hash) {
  return await bcrypt.compare(password, hash);
}

/* ---------- Auth Middleware ---------- */
async function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'Authorization header required' });
  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ error: 'Invalid auth format' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = { id: payload.id, email: payload.email };
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/* ---------- Routes ---------- */

// Health
app.get('/', (req, res) => res.json({ status: 'ok', time: new Date() }));

/* ---------- Auth: Signup / Login ---------- */

// Signup
app.post('/auth/signup', async (req, res) => {
  try {
    const { name, email, password, avatarUrl, bio } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: 'name, email and password are required' });

    const existing = await User.findOne({ email });
    if (existing) return res.status(409).json({ error: 'Email already in use' });

    const passwordHash = await hashPassword(password);
    const user = new User({ name, email, passwordHash, avatarUrl, bio });
    await user.save();

    const token = generateToken(user);
    res.status(201).json({ message: 'User created', token, user: { id: user._id, name: user.name, email: user.email, avatarUrl: user.avatarUrl, bio: user.bio } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'email and password required' });

    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await comparePassword(password, user.passwordHash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = generateToken(user);
    res.json({ message: 'Login successful', token, user: { id: user._id, name: user.name, email: user.email, avatarUrl: user.avatarUrl, bio: user.bio } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

/* ---------- Users: profile ---------- */

// Get public profile
app.get('/users/:id', async (req, res) => {
  try {
    const u = await User.findById(req.params.id).select('name email avatarUrl bio createdAt updatedAt');
    if (!u) return res.status(404).json({ error: 'User not found' });
    res.json(u);
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid user id' });
  }
});

// Update profile (owner only)
app.put('/users/:id', authMiddleware, async (req, res) => {
  try {
    if (req.user.id !== req.params.id) return res.status(403).json({ error: 'Not authorized to update this profile' });

    const { name, avatarUrl, bio } = req.body;
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    if (name !== undefined) user.name = name;
    if (avatarUrl !== undefined) user.avatarUrl = avatarUrl;
    if (bio !== undefined) user.bio = bio;

    await user.save();
    res.json({ message: 'Profile updated', user: { id: user._id, name: user.name, email: user.email, avatarUrl: user.avatarUrl, bio: user.bio } });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid request' });
  }
});

/* ---------- Posts: CRUD ---------- */

// Create post (auth)
app.post('/posts', authMiddleware, async (req, res) => {
  try {
    const { title, body, tags } = req.body;
    if (!title || !body) return res.status(400).json({ error: 'title and body required' });

    const post = new Post({ title, body, author: req.user.id, tags: Array.isArray(tags) ? tags : [] });
    await post.save();
    const populated = await post.populate('author', 'name email avatarUrl');
    res.status(201).json({ message: 'Post created', post: populated });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// List posts (public) with pagination, search, sort
app.get('/posts', async (req, res) => {
  try {
    const page = Math.max(1, parseInt(req.query.page || 1));
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit || 10)));
    const skip = (page - 1) * limit;
    const q = req.query.q ? { $text: { $search: req.query.q } } : {};

    // Optional tag filter
    if (req.query.tag) q.tags = req.query.tag;

    // Basic text index expectation (create in DB: db.posts.createIndex({ title: "text", body: "text" }))
    const posts = await Post.find(q)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .populate('author', 'name email avatarUrl');

    const total = await Post.countDocuments(q);
    res.json({ page, limit, total, posts });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get single post with comments
app.get('/posts/:id', async (req, res) => {
  try {
    const post = await Post.findById(req.params.id)
      .populate('author', 'name email avatarUrl');
    if (!post) return res.status(404).json({ error: 'Post not found' });

    // Get top-level comments and their replies (simple approach)
    const comments = await Comment.find({ post: post._id })
      .sort({ createdAt: 1 })
      .populate('author', 'name avatarUrl');

    res.json({ post, comments });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid post id' });
  }
});

// Update post (author only)
app.put('/posts/:id', authMiddleware, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user.id) return res.status(403).json({ error: 'Not authorized to edit this post' });

    const { title, body, tags } = req.body;
    if (title !== undefined) post.title = title;
    if (body !== undefined) post.body = body;
    if (tags !== undefined) post.tags = Array.isArray(tags) ? tags : post.tags;

    await post.save();
    res.json({ message: 'Post updated', post });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid post id or data' });
  }
});

// Delete post (author only)
app.delete('/posts/:id', authMiddleware, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user.id) return res.status(403).json({ error: 'Not authorized to delete this post' });

    await Comment.deleteMany({ post: post._id }); // remove comments for the post
    await post.remove();
    res.json({ message: 'Post and its comments deleted' });
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid post id' });
  }
});

/* ---------- Likes ---------- */

// Like/unlike a post (toggle)
app.post('/posts/:id/like', authMiddleware, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const uid = req.user.id;
    const idx = post.likes.findIndex(x => x.toString() === uid);
    if (idx === -1) {
      post.likes.push(uid);
      await post.save();
      return res.json({ message: 'Liked' });
    } else {
      post.likes.splice(idx, 1);
      await post.save();
      return res.json({ message: 'Unliked' });
    }
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid post id' });
  }
});

/* ---------- Comments ---------- */

// Add a comment to a post (auth). To reply, include parent comment id.
app.post('/posts/:id/comments', authMiddleware, async (req, res) => {
  try {
    const postId = req.params.id;
    const { body, parent } = req.body;
    if (!body) return res.status(400).json({ error: 'body is required' });

    const post = await Post.findById(postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    // If parent is provided, ensure it exists and belongs to same post
    if (parent) {
      const parentComment = await Comment.findById(parent);
      if (!parentComment) return res.status(400).json({ error: 'Parent comment not found' });
      if (parentComment.post.toString() !== postId) return res.status(400).json({ error: 'Parent comment does not belong to this post' });
    }

    const comment = new Comment({ post: postId, author: req.user.id, body, parent });
    await comment.save();
    await comment.populate('author', 'name avatarUrl');
    res.status(201).json({ message: 'Comment added', comment });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// List comments for a post (flat or nested reconstruction client-side)
app.get('/posts/:id/comments', async (req, res) => {
  try {
    const postId = req.params.id;
    const comments = await Comment.find({ post: postId })
      .sort({ createdAt: 1 })
      .populate('author', 'name avatarUrl');
    res.json(comments);
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Invalid post id' });
  }
});

/* ---------- Simple admin/help endpoints (not required) ---------- */

// Create text index for posts (run once): /admin/create-index
app.post('/admin/create-index', async (req, res) => {
  try {
    await Post.collection.createIndex({ title: 'text', body: 'text' });
    res.json({ message: 'Text index created on posts (title+body)' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Index creation failed' });
  }
});

/* ---------- Start Server ---------- */
app.listen(PORT, () => {
  console.log(`🚀 Server listening on port ${PORT}`);
  console.log(`🔧 Env: MONGODB_URI=${MONGODB_URI ? '[provided]' : '[default]'}, JWT_SECRET=${JWT_SECRET ? '[provided]' : '[default]'}`);
});

/**
 * Quick usage summary:
 * - POST /auth/signup  { name, email, password, avatarUrl?, bio? }  -> { token }
 * - POST /auth/login   { email, password } -> { token }
 * - GET  /users/:id    -> public profile
 * - PUT  /users/:id    -> update profile (auth, owner)
 * - POST /posts        -> create post (auth) { title, body, tags? }
 * - GET  /posts        -> list posts (pagination: ?page=&limit=, ?q=search, ?tag=)
 * - GET  /posts/:id    -> get post + comments
 * - PUT  /posts/:id    -> update post (auth, author)
 * - DELETE /posts/:id  -> delete post (auth, author)
 * - POST /posts/:id/like -> like/unlike (auth)
 * - POST /posts/:id/comments -> add comment (auth) { body, parent? }
 * - GET /posts/:id/comments  -> list comments
 *
 * Next improvements (optional):
 * - Add validation library (Joi/Zod) for request bodies
 * - Add pagination for comments, nested comment aggregation for threaded views
 * - Add file uploads (images) and store to S3
 * - Add refresh tokens, email verification, password reset flows
 * - Add tests, logging, and rate limiting
 */

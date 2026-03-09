import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import Database from 'better-sqlite3';
import { fileURLToPath } from 'url';
import { Client } from 'ldapts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || './data/movies.db';
const REQUIRED_GROUP_DN = (process.env.LDAP_REQUIRED_GROUP_DN || '').trim().toLowerCase();

const db = new Database(DB_PATH, { readonly: true, fileMustExist: true });

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(
  session({
    name: 'legacyldap.sid',
    secret: process.env.SESSION_SECRET || 'change-me-in-production',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: (process.env.COOKIE_SECURE || 'false').toLowerCase() === 'true',
      sameSite: 'lax',
      maxAge: 60 * 60 * 1000,
    },
  })
);

function escapeLDAP(value) {
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(/\*/g, '\\2a')
    .replace(/\(/g, '\\28')
    .replace(/\)/g, '\\29')
    .replace(/\0/g, '\\00');
}

function buildUserFilter(username) {
  const template = process.env.LDAP_USER_FILTER || '(sAMAccountName={{username}})';
  return template.replace('{{username}}', escapeLDAP(username));
}

function buildTlsOptions() {
  const rejectUnauthorized = (process.env.LDAP_REJECT_UNAUTHORIZED || 'true').toLowerCase() === 'true';
  const caPath = process.env.LDAP_CA_CERT_PATH;
  const tlsOptions = { rejectUnauthorized };

  if (caPath && fs.existsSync(caPath)) {
    tlsOptions.ca = [fs.readFileSync(caPath)];
  }

  return tlsOptions;
}

function isUserAuthorized(groups) {
  if (!REQUIRED_GROUP_DN) return true;
  return groups.some((group) => String(group).toLowerCase() === REQUIRED_GROUP_DN);
}

function getMovies() {
  const stmt = db.prepare('SELECT id, title, genre, rating FROM movies ORDER BY rating DESC, title ASC');
  return stmt.all();
}

async function authenticateAgainstLdap(username, password) {
  const client = new Client({
    url: process.env.LDAP_URL,
    timeout: 5000,
    connectTimeout: 5000,
    tlsOptions: buildTlsOptions(),
  });

  try {
    await client.bind(process.env.LDAP_BIND_DN, process.env.LDAP_BIND_PASSWORD);

    const { searchEntries } = await client.search(process.env.LDAP_BASE_DN, {
      scope: 'sub',
      filter: buildUserFilter(username),
      attributes: ['dn', 'cn', 'mail', 'memberOf', 'sAMAccountName', 'userPrincipalName'],
      sizeLimit: 1,
    });

    if (!searchEntries || searchEntries.length === 0) {
      throw new Error('Invalid credentials');
    }

    const user = searchEntries[0];
    const userDN = user.dn;

    if (!userDN) {
      throw new Error('User DN not found');
    }

    await client.bind(userDN, password);

    const groups = Array.isArray(user.memberOf)
      ? user.memberOf
      : user.memberOf
        ? [user.memberOf]
        : [];

    if (!isUserAuthorized(groups)) {
      throw new Error('User is authenticated but not authorized for this application');
    }

    return {
      dn: userDN,
      cn: user.cn || '',
      mail: user.mail || '',
      username: user.sAMAccountName || username,
      upn: user.userPrincipalName || '',
      groups,
    };
  } finally {
    await client.unbind().catch(() => {});
  }
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

app.get('/', (req, res) => {
  if (req.session.user) return res.redirect('/home');
  return res.redirect('/login');
});

app.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/home');
  return res.render('login', { error: null });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body || {};

  if (!username || !password) {
    return res.status(400).render('login', {
      error: 'Username and password are required.',
    });
  }

  try {
    const user = await authenticateAgainstLdap(username, password);
    req.session.user = user;
    return res.redirect('/home');
  } catch (err) {
    console.error('LDAP authentication failed:', err.message);
    return res.status(401).render('login', {
      error: err.message.includes('not authorized')
        ? 'Authentication succeeded, but you are not authorized for this application.'
        : 'Authentication failed.',
    });
  }
});

app.get('/home', requireAuth, (req, res) => {
  return res.render('home', {
    user: req.session.user,
    movies: getMovies(),
    requiredGroupDn: process.env.LDAP_REQUIRED_GROUP_DN || 'Not configured',
  });
});

app.post('/logout', requireAuth, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('legacyldap.sid');
    return res.redirect('/login');
  });
});

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Legacy LDAP web app listening on port ${PORT}`);
});
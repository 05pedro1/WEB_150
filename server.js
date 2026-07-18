require("dotenv").config();

const express = require("express");
const session = require("express-session");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const { Pool } = require("pg");
const path = require("path");

const app = express();

// Database Pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false,
  },
});

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
// HTML is sent only by explicit routes so it cannot bypass auth via /index.html.
app.get("/assets/style.css", (req, res) => {
  res.sendFile(path.join(__dirname, "style.css"));
});

// Session Middleware
app.use(
  session({
    secret: process.env.SESSION_SECRET || "your-secret-key",
    resave: false,
    saveUninitialized: false,
    cookie: {
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
      httpOnly: true,
      sameSite: "lax",
      path: "/",
    },
  })
);

// Passport Middleware
app.use(passport.initialize());
app.use(passport.session());

// Passport Google OAuth Strategy
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: process.env.GOOGLE_CALLBACK_URL || "http://localhost:3001/auth/google/callback",
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        // Cek apakah user sudah ada di database
        const result = await pool.query(
          "SELECT * FROM users WHERE google_id = $1",
          [profile.id]
        );

        if (result.rows.length > 0) {
          // User exists
          return done(null, result.rows[0]);
        } else {
          // Create new user
          const newUser = await pool.query(
            "INSERT INTO users (email, name, google_id, created_at, updated_at) VALUES ($1, $2, $3, NOW(), NOW()) RETURNING *",
            [profile.emails[0].value, profile.displayName, profile.id]
          );
          return done(null, newUser.rows[0]);
        }
      } catch (err) {
        return done(err, false);
      }
    }
  )
);

// Serialize user untuk session
passport.serializeUser((user, done) => {
  done(null, user.id);
});

// Deserialize user dari session
passport.deserializeUser(async (id, done) => {
  try {
    const result = await pool.query("SELECT * FROM users WHERE id = $1", [id]);
    done(null, result.rows[0]);
  } catch (err) {
    done(err, null);
  }
});

// Middleware untuk check authentication
const isAuthenticated = (req, res, next) => {
  if (req.isAuthenticated()) {
    res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
    return next();
  }
  res.redirect("/login");
};

// Routes
app.get("/", (req, res) => {
  res.redirect(req.isAuthenticated() ? "/dashboard" : "/login");
});

app.get("/login", (req, res) => {
  res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  if (req.isAuthenticated()) return res.redirect("/dashboard");
  res.sendFile(path.join(__dirname, "login.html"));
});

app.get(
  "/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
    // The app session may be gone while the browser is still signed in to
    // Google. Always ask which Google account should be used on a new login.
    prompt: "select_account",
  })
);

app.get(
  "/auth/google/callback",
  passport.authenticate("google", { failureRedirect: "/login" }),
  (req, res) => {
    res.redirect("/dashboard");
  }
);

app.get("/dashboard", isAuthenticated, (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/api/user", (req, res) => {
  if (req.isAuthenticated()) {
    res.json({
      authenticated: true,
      user: req.user,
    });
  } else {
    res.json({
      authenticated: false,
    });
  }
});

app.post("/logout", (req, res, next) => {
  req.logout((err) => {
    if (err) {
      return next(err);
    }
    req.session.destroy((sessionError) => {
      if (sessionError) return next(sessionError);
      res.clearCookie("connect.sid", {
        httpOnly: true,
        sameSite: "lax",
        path: "/",
      });
      res.redirect("/login");
    });
  });
});

app.get("/api/health", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW()");
    res.json({
      status: "ok",
      timestamp: result.rows[0].now,
    });
  } catch (err) {
    res.status(500).json({
      status: "error",
      message: err.message,
    });
  }
});

app.listen(3000, () => {
  console.log("Server running on port 3000");
});

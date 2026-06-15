import express from "express";
import session from "express-session";
import bcrypt from "bcrypt";
import { readFileSync, writeFileSync } from "fs";
import helmet from "helmet";
import cors from "cors";

import {
  validarRegistro,
  validarLogin,
  validarComentario,
  validationResult
} from "./middlewares/validators";

import {
  limiterGeral,
  limiterLogin
} from "./middlewares/rateLimiter";

const app = express();

app.use(helmet());
app.use(cors());
app.use(limiterGeral);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret: "MinhaChaveSuperSecreta_2026_AppSeguro",
    resave: false,
    saveUninitialized: false,
    cookie: {
      maxAge: 60 * 60 * 1000,
      httpOnly: true,
      secure: false
    }
  })
);

app.set("view engine", "ejs");
app.set("views", "./src/views");
app.use(express.static("public"));

function carregarUsers() {
  try {
    return JSON.parse(
      readFileSync("dados/usuarios.json", "utf-8")
    );
  } catch {
    return [];
  }
}

function salvarUsers(u: any[]) {
  writeFileSync(
    "dados/usuarios.json",
    JSON.stringify(u, null, 2)
  );
}

function carregarComentarios() {
  try {
    return JSON.parse(
      readFileSync("dados/comentarios.json", "utf-8")
    );
  } catch {
    return [];
  }
}

function salvarComentarios(c: any[]) {
  writeFileSync(
    "dados/comentarios.json",
    JSON.stringify(c, null, 2)
  );
}

function requireAdmin(
  req: any,
  res: any,
  next: any
) {
  if (!req.session.userId) {
    return res.redirect("/login");
  }

  if (req.session.userRole !== "admin") {
    return res.send("Acesso negado");
  }

  next();
}

// LOGIN

app.get("/login", (req: any, res) => {
  const flash = req.session.flash || null;
  req.session.flash = null;

  res.render("login", { flash });
});

app.post(
  "/login",
  limiterLogin,
  validarLogin,
  async (req: any, res: any) => {
    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      return res.status(400).json({
        erros: erros.array()
      });
    }

    const { email, senha } = req.body;

    const users = carregarUsers();

    const user = users.find(
      (u: any) => u.email === email
    );

    if (!user) {
      req.session.flash =
        "Email ou senha incorretos.";
      return res.redirect("/login");
    }

    const senhaValida = await bcrypt.compare(
      senha,
      user.senha
    );

    if (!senhaValida) {
      req.session.flash =
        "Email ou senha incorretos.";
      return res.redirect("/login");
    }

    req.session.userId = user.id;
    req.session.userName = user.nome;
    req.session.userRole = user.role;

    res.redirect("/");
  }
);

// REGISTRO

app.get("/registro", (req, res) => {
  res.render("registro", { flash: null });
});

app.post(
  "/registro",
  validarRegistro,
 async (req: any, res: any) => {
    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      return res.status(400).json({
        erros: erros.array()
      });
    }

    const { nome, email, senha } = req.body;

    const users = carregarUsers();

    const emailExiste = users.find(
      (u: any) => u.email === email
    );

    if (emailExiste) {
      req.session.flash =
        "Email já cadastrado";
      return res.redirect("/registro");
    }

    const senhaHash = await bcrypt.hash(
      senha,
      10
    );

    users.push({
      id: users.length + 1,
      nome,
      email,
      senha: senhaHash,
      role: "user"
    });

    salvarUsers(users);

    req.session.flash = "Conta criada!";
    res.redirect("/login");
  }
);

app.get("/logout", (req: any, res) => {
  req.session.destroy(() => {
    res.redirect("/login");
  });
});

// HOME

app.get("/", (req: any, res) => {
  if (!req.session.userId) {
    return res.redirect("/login");
  }

  const comentarios = carregarComentarios();

  const flash = req.session.flash || null;
  req.session.flash = null;

  res.render("home", {
    nome: req.session.userName,
    role: req.session.userRole,
    comentarios,
    flash
  });
});

// COMENTAR

app.post(
  "/comentar",
  validarComentario,
  (req: any, res: any) => {
    const erros = validationResult(req);

    if (!erros.isEmpty()) {
      return res.status(400).json({
        erros: erros.array()
      });
    }

    if (!req.session.userId) {
      return res.redirect("/login");
    }

    const coments = carregarComentarios();

    coments.push({
      id: coments.length + 1,
      userId: req.session.userId,
      autor: req.session.userName,
      texto: req.body.texto,
      data: new Date().toLocaleDateString(
        "pt-BR"
      )
    });

    salvarComentarios(coments);

    res.redirect("/");
  }
);

// EDITAR COMENTÁRIO

app.post(
  "/comentarios/:id/editar",
  (req: any, res) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    const coments =
      carregarComentarios();

    const c = coments.find(
      (c: any) =>
        c.id === Number(req.params.id)
    );

    if (
      c &&
      c.userId === req.session.userId
    ) {
      c.texto = req.body.texto;
      salvarComentarios(coments);
    }

    res.redirect("/");
  }
);

// REMOVER COMENTÁRIO

app.post(
  "/comentarios/:id/remover",
  (req: any, res) => {
    if (!req.session.userId) {
      return res.redirect("/login");
    }

    let coments =
      carregarComentarios();

    const comentario = coments.find(
      (c: any) =>
        c.id === Number(req.params.id)
    );

    if (
      comentario &&
      comentario.userId ===
        req.session.userId
    ) {
      coments = coments.filter(
        (c: any) =>
          c.id !== comentario.id
      );

      salvarComentarios(coments);
    }

    res.redirect("/");
  }
);

// API USUÁRIOS

app.get("/api/usuarios", (req, res) => {
  const users = carregarUsers();

  const usersSemSenha = users.map(
    ({ senha, ...rest }: any) => rest
  );

  res.json(usersSemSenha);
});

// ADMIN

app.get(
  "/admin",
  requireAdmin,
  (req, res) => {
    res.render("admin", {
      usuarios: carregarUsers(),
      flash: null
    });
  }
);

app.listen(3000, () => {
  console.log(
    "App Seguro rodando na porta 3000"
  );
});
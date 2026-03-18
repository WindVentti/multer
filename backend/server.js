const express = require('express')
const app = express()
const port = 3000
const multer = require('multer')
const path = require("path")
const fs = require("fs")
const jwt = require("jsonwebtoken")
const bcrypt = require("bcryptjs")
const cookieParser = require("cookie-parser")

const SECRET = "MYSECRETKEY"
const USERS_FILE = "./users.json"

app.set("view engine", "ejs")
//app.use("/uploads", express.static("uploads"))
app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())

app.use("/uploads/:username", (req, res, next) =>{
  const userFolder = path.join(__dirname, "uploads", req.params.username)
  express.static(userFolder)(req, res, next)
})


function getUsers() {
  if (!fs.existsSync(USERS_FILE)) return []
  return JSON.parse(fs.readFileSync(USERS_FILE, "utf-8"))
}

function saveUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2))
}


function authMiddleware(req, res, next) {
  const token = req.cookies.token
  if (!token) return res.redirect("/login")

  try {
    const decoded = jwt.verify(token, SECRET)
    req.user = decoded   
    next()
  } catch (err) {
    res.clearCookie("token")
    res.redirect("/login")
  }
}


const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const userFolder = path.join(__dirname, "uploads",  req.user.username);

    //creaete folder
    if(!fs.existsSync(userFolder)){
      fs.mkdirSync(userFolder, {recursive: true})
    }

    cb(null, userFolder);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + "-" + file.originalname
    cb(null, uniqueSuffix)
  }
})
const upload = multer({ storage })


app.get("/register", (req, res) => {
  res.render("register", { error: null })
})

app.post("/register", async (req, res) => {
  const { username, email, password } = req.body
  const users = getUsers()


  const exists = users.find(u => u.email === email)
  if (exists) {
    return res.render("register", { error: "Email already registered!" })
  }

  // hash password
  const hashedPassword = await bcrypt.hash(password, 10)
  users.push({ username, email, password: hashedPassword })
  saveUsers(users)

  res.redirect("/login")
})


app.get("/login", (req, res) => {
  res.render("login", { error: null })
})

app.post("/login", async (req, res) => {
  const { email, password } = req.body
  const users = getUsers()

  const user = users.find(u => u.email === email)
  if (!user) {
    return res.render("login", { error: "Invalid email or password!" })
  }

  const isMatch = await bcrypt.compare(password, user.password)
  if (!isMatch) {
    return res.render("login", { error: "Invalid email or password!" })
  }


  const token = jwt.sign(
    { username: user.username, email: user.email },
    SECRET,
    { expiresIn: "1d" }
  )

  res.cookie("token", token, { httpOnly: true })
  res.redirect("/")
})

app.get("/logout", (req, res) => {
  res.clearCookie("token")
  res.redirect("/login")
})


app.get("/", authMiddleware, (req, res) => {
  const userFolder = path.join(__dirname, "uploads", req.user.username);

  //create folder if first time login
  if(!fs.existsSync(userFolder)){
    fs.mkdirSync(userFolder, {recursive: true})
  }

  fs.readdir(userFolder, (err, files) => {
    res.render("index", { files: files || [], user: req.user })
  })
})


app.post("/profile", authMiddleware, upload.single("file"), (req, res) => {
  res.redirect("/")
})

app.get("/test", (req, res) => {
  res.send("server is working")
})

app.get("/testejs", (req, res) => {
  res.render("login", { error: null })
})

app.post("/delete/:filename", authMiddleware, (req, res) => {
  const filePath = path.join(__dirname, "uploads", req.user.username, req.params.filename)
  fs.unlink(filePath, (err) => {
    if (err) return res.send("Error deleting file")
    res.redirect("/")
  })
})

app.listen(port, () => {
  console.log(`App running on port ${port}`)
})
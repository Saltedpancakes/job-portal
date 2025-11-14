// ---------------------------------------------
// IMPORTS
// ---------------------------------------------
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
require("dotenv").config();

// ---------------------------------------------
// APP SETUP
// ---------------------------------------------
const app = express();
app.use(cors());
app.use(express.json());

// ---------------------------------------------
// MONGODB CONNECTION
// ---------------------------------------------
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected"))
  .catch((err) => console.log("❌ DB Error:", err));

// ---------------------------------------------
// USER SCHEMA
// ---------------------------------------------
const userSchema = new mongoose.Schema({
  name: String,
  email: String,
  password: String,
  otp: String,
  otpExpiry: Date,
});

const User = mongoose.model("User", userSchema);

// ---------------------------------------------
// NODEMAILER TRANSPORTER
// ---------------------------------------------
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL,
    pass: process.env.EMAIL_PASSWORD,
  },
});

// Verify transporter
transporter.verify((err, success) => {
  if (err) console.log("Transporter Error:", err);
  else console.log("✅ Transporter ready");
});

// ---------------------------------------------
// SIGNUP
// ---------------------------------------------
app.post("/api/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const exists = await User.findOne({ email });
    if (exists) return res.status(400).json({ message: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const newUser = new User({ name, email, password: hashed });

    await newUser.save();
    res.status(201).json({ message: "Signup successful!" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// ---------------------------------------------
// LOGIN
// ---------------------------------------------
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ message: "Incorrect password" });

    res.status(200).json({
      message: "Login successful",
      user: { name: user.name, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// ---------------------------------------------
// FORGOT PASSWORD - SEND OTP
// ---------------------------------------------
app.post("/api/forgot-password", async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(400).json({ message: "Email not registered" });

  const otp = Math.floor(100000 + Math.random() * 900000); // dynamic 6-digit OTP
  user.otp = otp;
  user.otpExpiry = Date.now() + 10 * 60 * 1000; // 10 mins expiry
  await user.save();

  try {
    await transporter.sendMail({
      from: process.env.EMAIL,
      to: email,
      subject: "Job Portal - Password Reset OTP",
      text: `Your OTP is: ${otp}. It expires in 10 minutes.`,
    });
    res.json({ message: "OTP sent to your email" });
  } catch (err) {
    console.log("OTP sending error:", err);
    res.status(500).json({ message: "Failed to send OTP. Check Gmail settings." });
  }
});

// ---------------------------------------------
// VERIFY OTP
// ---------------------------------------------
app.post("/api/verify-otp", async (req, res) => {
  const { email, otp } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(400).json({ message: "Invalid email" });

  if (user.otp !== otp)
    return res.status(400).json({ message: "Invalid OTP" });

  if (Date.now() > user.otpExpiry)
    return res.status(400).json({ message: "OTP expired" });

  res.json({ message: "OTP verified" });
});

// ---------------------------------------------
// RESET PASSWORD
// ---------------------------------------------
app.post("/api/reset-password", async (req, res) => {
  const { email, newPassword } = req.body;

  const hashed = await bcrypt.hash(newPassword, 10);

  await User.updateOne(
    { email },
    { $set: { password: hashed, otp: null, otpExpiry: null } }
  );

  res.json({ message: "Password reset successful!" });
});

// ---------------------------------------------
// START SERVER
// ---------------------------------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});

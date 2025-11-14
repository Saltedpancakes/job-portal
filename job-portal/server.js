// Signup API
app.post("/api/signup", async (req, res) => {
    const db = await connectDB();
    const { name, email, password } = req.body;

    // Check if user already exists
    const existingUser = await db.collection("users").findOne({ email });
    if (existingUser) {
        return res.status(400).json({ message: "User already exists" });
    }

    // Insert new user
    await db.collection("users").insertOne({
        name,
        email,
        password,  // NOTE: In production, always hash passwords
        role: "jobseeker",
        registeredDate: new Date()
    });

    res.json({ message: "Signup successful" });
});

// Login API
app.post("/api/login", async (req, res) => {
    const db = await connectDB();
    const { email, password } = req.body;

    const user = await db.collection("users").findOne({ email, password });
    if (!user) {
        return res.status(401).json({ message: "Invalid credentials" });
    }

    res.json({ message: "Login successful", user });
});

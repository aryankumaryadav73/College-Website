const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
require("dotenv").config();

const app = express();

app.use(cors({
    origin: "*",
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json());

const otpStore = new Map();
const sessionStore = new Map();

function normalizeEmail(raw) {
    return typeof raw === "string" ? raw.trim().toLowerCase() : "";
}

function extractToken(req) {
    const auth = req.headers.authorization;
    if (!auth || typeof auth !== "string") return "";
    return auth.replace(/^Bearer\s+/i, "").trim();
}

// Periodically remove expired OTPs and sessions from memory
setInterval(() => {
    const now = Date.now();
    for (const [key, val] of otpStore.entries()) {
        if (now > val.expiresAt) otpStore.delete(key);
    }
    for (const [key, val] of sessionStore.entries()) {
        if (now > val.expiresAt) sessionStore.delete(key);
    }
}, 10 * 60 * 1000).unref();

async function sendOtpViaBrevo(toEmail, otp) {
    const apiKey = process.env.BREVO_API_KEY;
    const senderEmail = process.env.SENDER_EMAIL || process.env.EMAIL_USER;

    if (!apiKey) {
        throw new Error("BREVO_API_KEY is not set in environment variables");
    }
    if (!senderEmail) {
        throw new Error("SENDER_EMAIL or EMAIL_USER is not set in environment variables");
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    try {
        const response = await fetch("https://api.brevo.com/v3/smtp/email", {
            method: "POST",
            headers: {
                "accept": "application/json",
                "content-type": "application/json",
                "api-key": apiKey
            },
            body: JSON.stringify({
                sender: {
                    name: "College Website",
                    email: senderEmail
                },
                to: [{ email: toEmail }],
                subject: "College Website - OTP",
                htmlContent: `
                    <h2>College Website</h2>
                    <p>Your OTP is:</p>
                    <h1>${otp}</h1>
                    <p>This OTP is valid for 5 minutes.</p>
                    <p>If you did not request this OTP, please ignore this email.</p>
                `
            }),
            signal: controller.signal
        });

        if (!response.ok) {
            const errText = await response.text();
            throw new Error(`Brevo API error (${response.status}): ${errText}`);
        }
    } finally {
        clearTimeout(timeoutId);
    }
}

app.get("/", (req, res) => {
    res.json({ success: true, status: "Server is running" });
});

app.post("/send-otp", async (req, res) => {
    const email = normalizeEmail(req.body?.email);

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({
            success: false,
            message: "Valid email is required"
        });
    }

    const otp = crypto.randomInt(100000, 1000000).toString();

    otpStore.set(email, {
        otp: otp,
        expiresAt: Date.now() + 5 * 60 * 1000,
        attempts: 0
    });

    try {
        await sendOtpViaBrevo(email, otp);

        console.log(`OTP sent to ${email}`);

        res.json({
            success: true,
            message: "OTP sent successfully"
        });
    } catch (error) {
        console.error("Email error:", error);
        otpStore.delete(email);

        res.status(500).json({
            success: false,
            message: error.message.includes("BREVO_API_KEY")
                ? "Email service not configured on server (missing BREVO_API_KEY)"
                : "Failed to send OTP"
        });
    }
});

app.post("/verify-otp", (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const otp = typeof req.body?.otp === "string"
        ? req.body.otp.trim()
        : String(req.body?.otp ?? "").trim();

    if (!email || !otp) {
        return res.status(400).json({
            success: false,
            message: "Email and OTP are required"
        });
    }

    const record = otpStore.get(email);

    if (!record) {
        return res.status(400).json({
            success: false,
            message: "OTP not found"
        });
    }

    if (Date.now() > record.expiresAt) {
        otpStore.delete(email);
        return res.status(400).json({
            success: false,
            message: "OTP expired"
        });
    }

    if (record.otp !== otp) {
        record.attempts++;

        if (record.attempts >= 3) {
            otpStore.delete(email);
            return res.status(400).json({
                success: false,
                message: "Too many incorrect attempts. Please request a new OTP."
            });
        }

        return res.status(400).json({
            success: false,
            message: `Invalid OTP. ${3 - record.attempts} attempts remaining.`
        });
    }

    otpStore.delete(email);

    const token = crypto.randomBytes(32).toString("hex");

    sessionStore.set(token, {
        email: email,
        expiresAt: Date.now() + 24 * 60 * 60 * 1000
    });

    res.json({
        success: true,
        message: "OTP verified successfully",
        token: token,
        email: email
    });
});

app.get("/check-session", (req, res) => {
    const token = extractToken(req);

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Not logged in"
        });
    }

    const session = sessionStore.get(token);

    if (!session) {
        return res.status(401).json({
            success: false,
            message: "Invalid session"
        });
    }

    if (Date.now() > session.expiresAt) {
        sessionStore.delete(token);
        return res.status(401).json({
            success: false,
            message: "Session expired"
        });
    }

    res.json({
        success: true,
        email: session.email
    });
});

// LOGOUT API
app.post("/logout", (req, res) => {
    const token = extractToken(req);

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "No authentication token found"
        });
    }

    sessionStore.delete(token);

    res.json({
        success: true,
        message: "Logged out successfully"
    });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});

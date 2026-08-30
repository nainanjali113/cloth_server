import nodemailer from 'nodemailer';
import dotenv from 'dotenv';

dotenv.config({ quiet: true });

// ✅ FIX 1: Port and secure settings
const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
    },
});

// 1. Email Verification OTP (Registration)
export const sendOTPEmail = async (email, first_name, otp) => {
    try {
        const info = await transporter.sendMail({
            from: `"E-Shop" <${process.env.SMTP_FROM_EMAIL || process.env.SMTP_USER}>`,
            to: email,
            subject: "Email Verification OTP",
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
                    <h2 style="color: #333;">Hello ${first_name},</h2>
                    <p>Thank you for registering with E-Shop. Please use the following OTP to verify your email address:</p>
                    <div style="background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 5px; margin: 20px 0;">
                        ${otp}
                    </div>
                    <p>This OTP is valid for 5 minutes.</p>
                    <p>If you didn't request this, please ignore this email.</p>
                </div>
            `
        });
        return { success: true, messageId: info.messageId };
    }
    catch (err) {
        console.error('Error sending OTP email:', err);
        // ✅ FIX 2: return instead of throw
        return { success: false, error: err.message };
    }
};

// 2. Password Reset OTP (Forgot Password)
export const sendPasswordResetEmail = async (email, name, otp) => {
    try {
        const info = await transporter.sendMail({
            from: `"E-Shop" <${process.env.SMTP_FROM_EMAIL || process.env.SMTP_USER}>`,
            to: email,
            subject: "Password Reset OTP",
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
                    <h2 style="color: #333;">Hello ${name},</h2>
                    <p>You have requested to reset your password. Please use the following OTP to reset your password:</p>
                    <div style="background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 5px; margin: 20px 0;">
                        ${otp}
                    </div>
                    <p>This OTP is valid for 5 minutes.</p>
                    <p>If you didn't request this, please ignore this email.</p>
                </div>
            `
        });
        return { success: true, messageId: info.messageId };
    } catch (err) {
        console.error('Error sending password reset email:', err);
        return { success: false, error: err.message };
    }
};

// 3. Password Change OTP (Logged-in user changing password)
export const sendPasswordChangeOTPEmail = async (email, name, otp) => {
    try {
        const info = await transporter.sendMail({
            from: `"E-Shop" <${process.env.SMTP_FROM_EMAIL || process.env.SMTP_USER}>`,
            to: email,
            subject: "Password Change OTP",
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
                    <h2 style="color: #333;">Hello ${name},</h2>
                    <p>You have requested to change your password. Please use the following OTP to change your password:</p>
                    <div style="background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 5px; margin: 20px 0;">
                        ${otp}
                    </div>
                    <p>This OTP is valid for 5 minutes.</p>
                    <p>If you didn't request this, please ignore this email or contact support immediately.</p>
                </div>
            `
        });
        return { success: true, messageId: info.messageId };
    } catch (err) {
        console.error('Error sending password change OTP email:', err);
        return { success: false, error: err.message };
    }
};
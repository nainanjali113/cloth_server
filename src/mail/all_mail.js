// utils/email.js
import nodemailer from 'nodemailer'

const transporter = nodemailer.createTransport({
  host: 'smtp.example.com',
  port: 587,
  secure: false,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
})

export const Email_Otp = async (email, name, user_otp) => {
  try {
    const info = await transporter.sendMail({
      from: '"E-Shop Team" <team@example.com>',
      to: email,                                  // use the passed email, not hardcoded
      subject: 'Your OTP code',
      text: `Hi ${name}, your OTP is ${user_otp}. It expires in 10 minutes.`,
      html: `<p>Hi <b>${name}</b>,</p>
             <p>Your OTP is <b style="font-size:20px">${user_otp}</b></p>
             <p>It expires in 10 minutes.</p>`,
    })
    console.log('Message sent:', info.messageId)
    return info
  } catch (err) {
    console.error('Error while sending mail:', err)
    throw err
  }
}
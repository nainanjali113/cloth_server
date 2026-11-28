// utils/email.js
import nodemailer from 'nodemailer'
import dotenv from 'dotenv'

dotenv.config({quiet:true})

const transporter = nodemailer.createTransport({
  host: 'smtp.gmail.com',
  port: 465,
  secure: true,
  auth: { user: process.env.SMTP_USER,
  pass: process.env.SMTP_PASS },
})

export const Email_Otp = async (email, first_name, otp) => {
  try {
    const info = await transporter.sendMail({
      from: process.env.SMTP_USER,
      to: email,                                  
      subject: 'Your OTP code',
      text: `Hi ${first_name}, your OTP is ${otp}. It expires in 5 minutes.`,
      html: `<p>Hi <b>${first_name}</b>,</p>
             <p>Your OTP is <b style="font-size:20px">${otp}</b></p>
             <p>It expires in 5 minutes.</p>`,
    })
    console.log('Message sent:', info.messageId)
    return info
  } 
  catch (err) {console.error('Error while sending mail:', err)
    throw err }
}
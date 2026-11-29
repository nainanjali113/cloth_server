// routes/user_routes.js
import express from 'express'
import multer from 'multer'
import {
    Create_account, Verify_Otp, Resend_Otp, Login, Update_Profile, Add_Address, Update_Address, Delete_Address,
    Forgot_Password, Reset_Password } from '../controller/user_controller.js'
import { protect } from '../middleware/auth.js'

export const router = express.Router()

const upload = multer({ storage: multer.diskStorage({}) })

// public
router.post('/create-account', Create_account)
router.post('/verify-otp', Verify_Otp)
router.post('/resend-otp', Resend_Otp)
router.post('/login', Login)
router.post('/forgot-password', Forgot_Password)
router.post('/reset-password', Reset_Password)

// protected
router.patch('/profile', protect, Update_Profile)
router.post('/address', protect, Add_Address)
router.patch('/address/:address_id', protect, Update_Address)
router.delete('/address/:address_id', protect, Delete_Address)


router.use((req, res)=>{ res.status(404).send({status:false, success:false, msg:'Page Not Found...'}) })



import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import dotenv from 'dotenv'
import User from '../model/user_model.js'
import { Email_Otp } from '../mail/all_mail.js'
import { generateOtp, OTP_EXPIRY_MS,OTP_MAX_ATTEMPTS,OTP_RESEND_COOLDOWN_MS,LOCK_DURATIONS_MS,} from '../utils/otpLock.js'

dotenv.config({quiet:true})

const signToken = (user) =>
    jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1d' })

function applyLock(state) {
    // state = verification.user
    if (state.lock_level < LOCK_DURATIONS_MS.length) state.lock_level += 1
    const idx = Math.min(state.lock_level - 1, LOCK_DURATIONS_MS.length - 1)
    const duration = LOCK_DURATIONS_MS[idx]
    state.lock_until = new Date(Date.now() + duration)
    state.otp_attempts = 0
    return duration
}

// 1. CREATE ACCOUNT 
export const Create_account = async (req, res) => {
    try {
        const { first_name, last_name, gender, email, password } = req.body
        if (!first_name || !last_name || !gender || !email || !password)
            return res.status(400).json({ success: false, message: 'All fields required' })

        const existing = await User.findOne({ email: email })
        if (existing) return res.status(409).json({ success: false, message: 'Email already registered' })

        const hashed = await bcrypt.hash(password, 10)
        const otp = generateOtp()

        const user = await User.create({
            first_name, last_name, gender,
            email: email.toLowerCase(),
            password: hashed,
            'verification.user.user_otp': otp,
            'verification.user.otp_expired': new Date(Date.now() + OTP_EXPIRY_MS),
            'verification.user.last_otp_sent': new Date(),
        })

        await Email_Otp(user.email, user.first_name, otp)

        return res.status(201).json({
            success: true,
            message: 'Account created. OTP sent to email.',
            user_id: user._id,
        })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}


// 2. VERIFY OTP  (with 3-wrong-attempt escalating lock)
export const Verify_Otp = async (req, res) => {
    try {
        const { email, otp } = req.body
        if (!email || !otp) return res.status(400).json({ success: false, message: 'Email & OTP required' })

        const user = await User.findOne({ email: email.toLowerCase() }).select(
            '+verification.user.user_otp'
        )
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const v = user.verification.user

        // 1) already verified?
        if (v.is_verified) return res.status(400).json({ success: false, message: 'Already verified' })

        // 2) currently locked?
        if (v.lock_until && v.lock_until > new Date()) {
            const mins = Math.ceil((v.lock_until - Date.now()) / 60000)
            return res.status(423).json({
                success: false,
                message: `Account locked. Try again in ${mins} minute(s).`,
                lock_until: v.lock_until,
            })
        }

        // 3) OTP expired?
        if (!v.otp_expired || v.otp_expired < new Date()) {
            return res.status(400).json({ success: false, message: 'OTP expired. Please resend.' })
        }

        // 4) compare
        if (String(v.user_otp) !== String(otp)) {
            v.otp_attempts += 1
            if (v.otp_attempts >= OTP_MAX_ATTEMPTS) {
                const duration = applyLock(v)
                await user.save()
                const mins = Math.ceil(duration / 60000)
                return res.status(423).json({
                    success: false,
                    message: `Too many wrong attempts. Account locked for ${mins} minute(s).`,
                    lock_until: v.lock_until,
                })
            }
            await user.save()
            return res.status(400).json({
                success: false,
                message: `Wrong OTP. ${OTP_MAX_ATTEMPTS - v.otp_attempts} attempt(s) left.`,
            })
        }

        // 5) success → reset
        v.is_verified = true
        v.user_otp = null
        v.otp_expired = null
        v.otp_attempts = 0
        v.lock_until = null
        v.lock_level = 0
        user.is_active = true
        await user.save()

        const token = signToken(user)
        return res.json({ success: true, message: 'Verified successfully', token })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 3. RESEND OTP  (respects lock + cooldown)
export const Resend_Otp = async (req, res) => {
    try {
        const { email } = req.body
        const user = await User.findOne({ email: email })
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const v = user.verification.user
        if (v.is_verified) return res.status(400).json({ success: false, message: 'Already verified' })

        if (v.lock_until && v.lock_until > new Date()) {
            const mins = Math.ceil((v.lock_until - Date.now()) / 60000)
            return res.status(423).json({
                success: false,
                message: `Account locked. Try again in ${mins} minute(s).`,
                lock_until: v.lock_until,
            })
        }

        if (v.last_otp_sent && Date.now() - v.last_otp_sent < OTP_RESEND_COOLDOWN_MS) {
            const secs = Math.ceil((OTP_RESEND_COOLDOWN_MS - (Date.now() - v.last_otp_sent)) / 1000)
            return res.status(429).json({ success: false, message: `Wait ${secs}s before resending` })
        }

        const otp = generateOtp()
        v.user_otp = otp
        v.otp_expired = new Date(Date.now() + OTP_EXPIRY_MS)
        v.last_otp_sent = new Date()
        v.otp_attempts = 0
        await user.save()

        await Email_Otp(user.email, user.first_name, otp)
        return res.json({ success: true, message: 'OTP resent' })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 4. LOGIN
export const Login = async (req, res) => {
    try {
        const { email, password } = req.body
        if (!email || !password) return res.status(400).json({ success: false, message: 'Email & password required' })

        const user = await User.findOne({ email: email.toLowerCase() }).select('+password')
        if (!user) return res.status(401).json({ success: false, message: 'Invalid credentials' })
        if (user.is_deleted) return res.status(403).json({ success: false, message: 'Account deleted' })

        const ok = await bcrypt.compare(password, user.password)
        if (!ok) return res.status(401).json({ success: false, message: 'Invalid credentials' })

        if (!user.verification.user.is_verified)
            return res.status(403).json({ success: false, message: 'Please verify your email first' })

        const token = signToken(user)
        return res.json({
            success: true,
            message: 'Login successful',
            token,
            user: { id: user._id, first_name: user.first_name, email: user.email, role: user.role },
        })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 5. UPDATE PROFILE (name, gender, image — NOT email)
export const Update_Profile = async (req, res) => {
    try {
        const { first_name, last_name, gender, profile_img } = req.body

        // block email & password changes here
        if (req.body.email || req.body.password)
            return res.status(400).json({ success: false, message: 'Email/password cannot be changed here' })

        const updates = {}
        if (first_name) updates.first_name = first_name
        if (last_name) updates.last_name = last_name
        if (gender) updates.gender = gender
        if (profile_img) updates.profile_img = profile_img

        const user = await User.findByIdAndUpdate(req.user.id, updates, { new: true, runValidators: true })
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        return res.json({ success: true, message: 'Profile updated', user })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 6. ADDRESS CRUD
export const Add_Address = async (req, res) => {
    try {
        const user = await User.findById(req.user.id)
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const { is_default, ...rest } = req.body
        if (is_default) user.address_list.forEach((a) => (a.is_default = false))
        user.address_list.push({ ...rest, is_default: !!is_default })
        await user.save()

        return res.json({ success: true, message: 'Address added', address_list: user.address_list })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

export const Update_Address = async (req, res) => {
    try {
        const { address_id } = req.params
        const user = await User.findById(req.user.id)
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const addr = user.address_list.id(address_id)
        if (!addr) return res.status(404).json({ success: false, message: 'Address not found' })

        const { is_default, ...rest } = req.body
        Object.assign(addr, rest)
        if (is_default) {
            user.address_list.forEach((a) => (a.is_default = false))
            addr.is_default = true
        }
        await user.save()

        return res.json({ success: true, message: 'Address updated', address_list: user.address_list })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

export const Delete_Address = async (req, res) => {
    try {
        const { address_id } = req.params
        const user = await User.findById(req.user.id)
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const addr = user.address_list.id(address_id)
        if (!addr) return res.status(404).json({ success: false, message: 'Address not found' })

        addr.deleteOne()
        await user.save()
        return res.json({ success: true, message: 'Address deleted', address_list: user.address_list })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 7. FORGOT PASSWORD — request OTP
export const Forgot_Password = async (req, res) => {
    try {
        const { email } = req.body
        const user = await User.findOne({ email: email?.toLowerCase() })
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const v = user.verification.user
        if (v.lock_until && v.lock_until > new Date()) {
            const mins = Math.ceil((v.lock_until - Date.now()) / 60000)
            return res.status(423).json({ success: false, message: `Locked. Try again in ${mins}m` })
        }

        const otp = generateOtp()
        v.user_otp = otp
        v.otp_expired = new Date(Date.now() + OTP_EXPIRY_MS)
        v.last_otp_sent = new Date()
        v.otp_attempts = 0
        await user.save()

        await Email_Otp(user.email, user.first_name, otp)
        return res.json({ success: true, message: 'OTP sent to your email' })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}

// 8. RESET PASSWORD — verify OTP + set new password
export const Reset_Password = async (req, res) => {
    try {
        const { email, otp, new_password } = req.body
        if (!email || !otp || !new_password)
            return res.status(400).json({ success: false, message: 'All fields required' })

        const user = await User.findOne({ email: email.toLowerCase() }).select(
            '+verification.user.user_otp'
        )
        if (!user) return res.status(404).json({ success: false, message: 'User not found' })

        const v = user.verification.user

        if (v.lock_until && v.lock_until > new Date()) {
            const mins = Math.ceil((v.lock_until - Date.now()) / 60000)
            return res.status(423).json({ success: false, message: `Locked. Try again in ${mins}m` })
        }

        if (!v.otp_expired || v.otp_expired < new Date())
            return res.status(400).json({ success: false, message: 'OTP expired' })

        if (String(v.user_otp) !== String(otp)) {
            v.otp_attempts += 1
            if (v.otp_attempts >= OTP_MAX_ATTEMPTS) {
                const duration = applyLock(v)
                await user.save()
                const mins = Math.ceil(duration / 60000)
                return res.status(423).json({
                    success: false,
                    message: `Too many wrong attempts. Locked for ${mins}m`,
                    lock_until: v.lock_until,
                })
            }
            await user.save()
            return res.status(400).json({
                success: false,
                message: `Wrong OTP. ${OTP_MAX_ATTEMPTS - v.otp_attempts} attempt(s) left`,
            })
        }

        // success
        user.password = await bcrypt.hash(new_password, 10)
        v.user_otp = null
        v.otp_expired = null
        v.otp_attempts = 0
        v.lock_until = null
        v.lock_level = 0
        await user.save()

        return res.json({ success: true, message: 'Password reset successful' })
    } catch (err) {
        return res.status(500).json({ success: false, message: err.message })
    }
}



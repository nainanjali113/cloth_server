import mongoose from 'mongoose'
import { validName, validEmail, validGender, validOTP, validPincode }
    from '../validation/all_validation.js'
import bcrypt from 'bcryptjs'

const userSchema = new mongoose.Schema({
    profile_img: {
        url: { type: String, default: null },
        public_id: { type: String, default: null }, },
    first_name: { type: String, required: [true, 'First name is required'], trim: true, validate: [validName, 'Enter valid name'] },
    last_name: { type: String, required: [true, 'Last name is required'], trim: true, validate: [validName, 'Enter valid name'] },
    gender: { type: String, required: [true, 'Gender is required'], enum: ['male', 'female', 'other'],
        validate: [validGender, 'Enter a valid Gender'] },
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
    email: { type: String, required: [true, 'Email is required'], trim: true, lowercase: true, unique: true,
        validate: [validEmail, 'Enter valid email id'] },
    password: { type: String, required: [true, 'Password is required'], select: false },

    order_list: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Order' }],
    cart_list: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Cart' }],

    address_list: [
        {
            label: { type: String, default: 'Home' },
            full_name: String,
            address_line1: String,
            address_line2: String,
            city: String,
            state: String,
            country: String,
            phone: { type: String },
            pincode: { type: String, required: false, validate: [validPincode, 'Enter a valid Pincode'] },
            is_default: { type: Boolean, default: false },
        },],

    is_active: { type: Boolean, default: true },
    is_deleted: { type: Boolean, default: false },

    verification: {
        user: {
            user_otp: { type: String, default: null,
                validate: { validator: (v) => v === null || v === undefined || validOTP(v), message: 'Enter valid OTP' } },
            otp_expired: { type: Date, default: null },
            is_verified: { type: Boolean, default: false },
            otp_attempts: { type: Number, default: 0 },     // wrong attempts
            lock_until: { type: Date, default: null },  // account locked till
            lock_level: { type: Number, default: 0 },     // 0,1,2,3,4 escalation index
            last_otp_sent: { type: Date, default: null },  // for resend cooldown
        },
        admin: {
            user_otp: { type: String, default: null, select: false },
            otp_expired: { type: Date, default: null },
            is_verified: { type: Boolean, default: false },
        },
    },
},
    { timestamps: true })

userSchema.pre('save', async function () {
    if (this.isModified('password')) {
        const salt = await bcrypt.genSalt(10);
        this.password = await bcrypt.hash(this.password, salt)
    }
});


export default mongoose.model('User', userSchema)
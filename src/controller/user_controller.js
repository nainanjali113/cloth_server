import User from '../model/user_model.js';
import { generateOTP, isAccountLocked, getRemainingLockTime, calculateLockDuration } from '../utils/otpUtils.js';
import { sendOTPEmail, sendPasswordResetEmail, sendPasswordChangeOTPEmail } from '../mail/all_mail_format.js';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import { ValidName, ValidEmail, ValidGender, ValidPassword } from '../validation/validation.js';
import { allError } from '../middleware/errorhandling.js'

dotenv.config({ quiet: true });

const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';
const OTP_EXPIRY_MINUTES = 5;

export const createAccount = async (req, res) => {
    try {
        const { first_name, last_name, gender, email, password } = req.body;

        if (!first_name) return res.status(400).json({ success: false, message: 'First name is required' });
        if (!last_name) return res.status(400).json({ success: false, message: 'Last name is required' });
        if (!gender) return res.status(400).json({ success: false, message: 'Gender is required' });
        if (!email) return res.status(400).json({ success: false, message: 'Email is required' });
        if (!password) return res.status(400).json({ success: false, message: 'Password is required' });

        if (!ValidName(first_name)) return res.status(400).json({ success: false, message: 'Invalid first name' });
        if (!ValidName(last_name)) return res.status(400).json({ success: false, message: 'Invalid last name' });
        if (!ValidGender(gender)) return res.status(400).json({ success: false, message: 'Invalid gender' });
        if (!ValidEmail(email)) return res.status(400).json({ success: false, message: 'Invalid email' });
        if (!ValidPassword(password)) return res.status(400).json({ success: false, message: 'Invalid password' });

        const existingUser = await User.findOne({ email: email.toLowerCase() });
        if (existingUser) { return res.status(400).json({ success: false, message: 'User already exists with this email' }) }

        const hashedPassword = await bcrypt.hash(password, 10);
        const otp = generateOTP();
        const otpExpiry = new Date(Date.now() + 5 * 60 * 1000);

        const user = await User.create({
            first_name,
            last_name,
            gender,
            email: email.toLowerCase(),
            password: hashedPassword,
            verification: {
                otp: otp,
                otp_expiry: otpExpiry,
                is_verified: false,
                otp_attempts: 0,
                max_otp_attempts: 3,
                lock_until: null, lock_count: 0,
                last_otp_sent: new Date()
            },
        });

        // ✅ FIX: await the email + log failure instead of firing and forgetting
        const emailResult = await sendOTPEmail(email, first_name, otp);
        if (!emailResult.success) {
            console.error('Failed to send OTP email during signup:', emailResult.error);
        }

        res.status(201).json({
            success: true, message: 'Account created successfully. Please verify your email with OTP.',
            data: { user_id: user._id, email: user.email, name: `${first_name} ${last_name}` }
        });
    }
    catch (error) { allError(error, res) }
};


export const verifyOTP = async (req, res) => {
    try {
        const { email, otp } = req.body;

        if (!email || !otp) return res.status(400).json({ success: false, message: 'Email and OTP are required' });

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        // Check if account is locked
        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            })
        }

        // Check if already verified
        if (user.verification.is_verified) {
            return res.status(400).json({ success: false, message: 'Email already verified' });
        }

        // Check OTP expiry
        if (new Date(user.verification.otp_expiry) < new Date()) {
            return res.status(400).json({ success: false, message: 'OTP has expired. Please request a new one.' })
        }

        // ✅ FIX: compare as strings to avoid type-mismatch (number vs string) false negatives
        if (String(user.verification.otp) !== String(otp)) {
            user.verification.otp_attempts += 1;

            // Check if max attempts reached
            if (user.verification.otp_attempts >= user.verification.max_otp_attempts) {
                user.verification.lock_count += 1;
                const lockDuration = calculateLockDuration(user.verification.lock_count);
                user.verification.lock_until = new Date(Date.now() + lockDuration.milliseconds);
                user.verification.otp_attempts = 0;

                await user.save();

                return res.status(403).json({
                    success: false,
                    message: `Too many failed attempts. Account locked for ${lockDuration.duration} ${lockDuration.unit}(s).`,
                    lock_duration: lockDuration.duration,
                    lock_unit: lockDuration.unit,
                    lock_count: user.verification.lock_count
                });
            }

            await user.save();

            return res.status(400).json({
                success: false,
                message: `Invalid OTP. ${user.verification.max_otp_attempts - user.verification.otp_attempts} attempts remaining.`,
                attempts_remaining: user.verification.max_otp_attempts - user.verification.otp_attempts
            });
        }

        // OTP is correct - verify user
        user.verification.is_verified = true;
        user.verification.otp = null;
        user.verification.otp_expiry = null;
        user.verification.otp_attempts = 0;
        user.verification.lock_until = null;
        user.is_active = true;
        await user.save();

        // Generate JWT token
        const token = jwt.sign({ userId: user._id, email: user.email, role: user.role },
            JWT_SECRET, { expiresIn: '1d' });

        res.status(200).json({
            success: true, message: 'Email verified successfully',
            data: {
                token, user: {
                    id: user._id, email: user.email,
                    name: `${user.first_name} ${user.last_name}`, role: user.role,
                    is_verified: user.verification.is_verified
                }
            }
        });

    }
    catch (error) {
        console.error('Verify OTP error:', error);
        res.status(500).json({ success: false, message: 'Error verifying OTP', error: error.message });
    }
};

// 3. Resend OTP
export const resendOTP = async (req, res) => {
    try {
        const { email } = req.body;

        if (!email) return res.status(400).json({ success: false, message: 'Email is required' })

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) { return res.status(404).json({ success: false, message: 'User not found' }); }

        // Check if already verified
        if (user.verification.is_verified) {
            return res.status(400).json({ success: false, message: 'Email already verified' })
        }

        // Check if account is locked
        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        // Check if OTP was sent recently (prevent spam)
        if (user.verification.last_otp_sent) {
            const lastSent = new Date(user.verification.last_otp_sent);
            const now = new Date();
            const diffMinutes = (now - lastSent) / (1000 * 60);

            if (diffMinutes < 2) {
                return res.status(429).json({ success: false, message: 'Please wait 2 minutes before requesting a new OTP' });
            }
        }

        // Generate new OTP
        const newOtp = generateOTP();
        const otpExpiry = new Date(Date.now() + 5 * 60 * 1000);

        user.verification.otp = newOtp;
        user.verification.otp_expiry = otpExpiry;
        user.verification.otp_attempts = 0;
        user.verification.last_otp_sent = new Date();
        await user.save();

        // ✅ FIX: await the email + log failure
        const emailResult = await sendOTPEmail(email, user.first_name, newOtp);
        if (!emailResult.success) {
            console.error('Failed to resend OTP email:', emailResult.error);
        }

        res.status(200).json({ success: true, message: 'New OTP sent successfully to your email' });

    }
    catch (error) {
        console.error('Resend OTP error:', error);
        res.status(500).json({ success: false, message: 'Error resending OTP', error: error.message })
    }
};

// 4. Login User
export const loginUser = async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: 'Email and password are required'
            });
        }

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'Invalid credentials'
            });
        }

        // Check if account is locked
        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        // Check if email is verified
        if (!user.verification.is_verified) {
            return res.status(403).json({
                success: false,
                message: 'Please verify your email before logging in'
            });
        }

        // Check password
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({
                success: false,
                message: 'Invalid credentials'
            });
        }

        // Update last login
        user.last_login = new Date();
        await user.save();

        // Generate JWT token
        const token = jwt.sign(
            { userId: user._id, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.status(200).json({
            success: true,
            message: 'Login successful',
            data: {
                token,
                user: {
                    id: user._id,
                    email: user.email,
                    name: `${user.first_name} ${user.last_name}`,
                    role: user.role,
                    is_verified: user.verification.is_verified,
                    profile_img: user.profileImg
                }
            }
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            success: false,
            message: 'Error logging in',
            error: error.message
        });
    }
};

// 5. Update Profile (with Profile Image)
export const updateProfile = async (req, res) => {
    try {
        const userId = req.user.userId;
        const { first_name, last_name, gender, phone, address } = req.body;

        // Get profile image from multer
        const profileImg = req.file ? req.file.path || req.file.location : null;

        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        // Update fields
        if (first_name) user.first_name = first_name;
        if (last_name) user.last_name = last_name;
        if (gender) user.gender = gender;
        if (phone) user.phone = phone;
        if (address) user.address = address;
        if (profileImg) user.profileImg = profileImg;

        await user.save();

        // Remove sensitive data
        const userData = user.toObject();
        delete userData.password;
        delete userData.verification;

        res.status(200).json({
            success: true,
            message: 'Profile updated successfully',
            data: userData
        });

    } catch (error) {
        console.error('Update profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Error updating profile',
            error: error.message
        });
    }
};

// 6. Send Password Change OTP
export const sendPasswordChangeOTP = async (req, res) => {
    try {
        const userId = req.user.userId;

        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        // Check if account is locked
        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        // Check if OTP was sent recently (prevent spam)
        if (user.verification.last_otp_sent) {
            const lastSent = new Date(user.verification.last_otp_sent);
            const now = new Date();
            const diffMinutes = (now - lastSent) / (1000 * 60);

            if (diffMinutes < 2) {
                return res.status(429).json({
                    success: false,
                    message: 'Please wait 2 minutes before requesting a new OTP'
                });
            }
        }

        // Generate OTP for password change
        const otp = generateOTP();
        const otpExpiry = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);

        // Store OTP in verification
        user.verification.otp = otp;
        user.verification.otp_expiry = otpExpiry;
        user.verification.otp_attempts = 0;
        user.verification.last_otp_sent = new Date();
        await user.save();

        // Send password change OTP email
        const emailResult = await sendPasswordChangeOTPEmail(user.email, user.first_name, otp);
        if (!emailResult.success) {
            console.error('Failed to send password change OTP email:', emailResult.error);
        }

        res.status(200).json({
            success: true,
            message: 'Password change OTP sent to your email'
        });

    } catch (error) {
        console.error('Send password change OTP error:', error);
        res.status(500).json({
            success: false,
            message: 'Error sending password change OTP',
            error: error.message
        });
    }
};

// 7. Change Password (with OTP Verification)
export const changePassword = async (req, res) => {
    try {
        const userId = req.user.userId;
        const { otp, new_password } = req.body;

        if (!otp || !new_password) {
            return res.status(400).json({
                success: false,
                message: 'OTP and new password are required'
            });
        }

        if (new_password.length < 6) {
            return res.status(400).json({
                success: false,
                message: 'New password must be at least 6 characters'
            });
        }

        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        // Check if account is locked
        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        // Check OTP expiry
        if (new Date(user.verification.otp_expiry) < new Date()) {
            return res.status(400).json({
                success: false,
                message: 'OTP has expired. Please request a new one.'
            });
        }

        // ✅ FIX: string comparison
        if (String(user.verification.otp) !== String(otp)) {
            user.verification.otp_attempts += 1;

            if (user.verification.otp_attempts >= user.verification.max_otp_attempts) {
                user.verification.lock_count += 1;
                const lockDuration = calculateLockDuration(user.verification.lock_count);
                user.verification.lock_until = new Date(Date.now() + lockDuration.milliseconds);
                user.verification.otp_attempts = 0;

                await user.save();

                return res.status(403).json({
                    success: false,
                    message: `Too many failed attempts. Account locked for ${lockDuration.duration} ${lockDuration.unit}(s).`,
                    lock_duration: lockDuration.duration,
                    lock_unit: lockDuration.unit
                });
            }

            await user.save();

            return res.status(400).json({
                success: false,
                message: `Invalid OTP. ${user.verification.max_otp_attempts - user.verification.otp_attempts} attempts remaining.`,
                attempts_remaining: user.verification.max_otp_attempts - user.verification.otp_attempts
            });
        }

        // OTP is correct - change password
        const hashedPassword = await bcrypt.hash(new_password, 10);
        user.password = hashedPassword;
        user.verification.otp = null;
        user.verification.otp_expiry = null;
        user.verification.otp_attempts = 0;
        user.verification.lock_until = null;
        await user.save();

        res.status(200).json({
            success: true,
            message: 'Password changed successfully'
        });

    } catch (error) {
        console.error('Change password error:', error);
        res.status(500).json({
            success: false,
            message: 'Error changing password',
            error: error.message
        });
    }
};

// 8. Get Profile (if needed)
export const getProfile = async (req, res) => {
    try {
        const userId = req.user.userId;
        const user = await User.findById(userId)
            .select('-password -verification.otp -verification.otp_expiry');

        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        res.status(200).json({
            success: true,
            data: user
        });

    } catch (error) {
        console.error('Get profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Error fetching profile',
            error: error.message
        });
    }
};

// 9. Forgot Password (Send OTP)
export const forgotPassword = async (req, res) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({
                success: false,
                message: 'Email is required'
            });
        }

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        const otp = generateOTP();
        const otpExpiry = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);

        user.verification.otp = otp;
        user.verification.otp_expiry = otpExpiry;
        user.verification.otp_attempts = 0;
        user.verification.last_otp_sent = new Date();
        await user.save();

        const emailResult = await sendPasswordResetEmail(email, user.first_name, otp);
        if (!emailResult.success) {
            console.error('Failed to send password reset email:', emailResult.error);
        }

        res.status(200).json({
            success: true,
            message: 'Password reset OTP sent to your email'
        });

    } catch (error) {
        console.error('Forgot password error:', error);
        res.status(500).json({
            success: false,
            message: 'Error sending password reset OTP',
            error: error.message
        });
    }
};

// 10. Reset Password
export const resetPassword = async (req, res) => {
    try {
        const { email, otp, new_password } = req.body;

        if (!email || !otp || !new_password) {
            return res.status(400).json({
                success: false,
                message: 'Email, OTP, and new password are required'
            });
        }

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found'
            });
        }

        if (isAccountLocked(user)) {
            const remainingTime = getRemainingLockTime(user);
            return res.status(403).json({
                success: false,
                message: `Account is locked. Please try again after ${Math.ceil(remainingTime / 60)} minutes.`,
                remaining_time: remainingTime
            });
        }

        if (new Date(user.verification.otp_expiry) < new Date()) {
            return res.status(400).json({
                success: false,
                message: 'OTP has expired. Please request a new one.'
            });
        }

        // ✅ FIX: string comparison
        if (String(user.verification.otp) !== String(otp)) {
            user.verification.otp_attempts += 1;

            if (user.verification.otp_attempts >= user.verification.max_otp_attempts) {
                user.verification.lock_count += 1;
                const lockDuration = calculateLockDuration(user.verification.lock_count);
                user.verification.lock_until = new Date(Date.now() + lockDuration.milliseconds);
                user.verification.otp_attempts = 0;
                await user.save();

                return res.status(403).json({
                    success: false,
                    message: `Too many failed attempts. Account locked for ${lockDuration.duration} ${lockDuration.unit}(s).`,
                    lock_duration: lockDuration.duration,
                    lock_unit: lockDuration.unit
                });
            }

            await user.save();
            return res.status(400).json({
                success: false,
                message: `Invalid OTP. ${user.verification.max_otp_attempts - user.verification.otp_attempts} attempts remaining.`,
                attempts_remaining: user.verification.max_otp_attempts - user.verification.otp_attempts
            });
        }

        const hashedPassword = await bcrypt.hash(new_password, 10);
        user.password = hashedPassword;
        user.verification.otp = null;
        user.verification.otp_expiry = null;
        user.verification.otp_attempts = 0;
        user.verification.lock_until = null;
        await user.save();

        res.status(200).json({
            success: true,
            message: 'Password reset successfully'
        });

    } catch (error) {
        console.error('Reset password error:', error);
        res.status(500).json({
            success: false,
            message: 'Error resetting password',
            error: error.message
        });
    }
};
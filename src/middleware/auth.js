// middleware/auth.js
import jwt from 'jsonwebtoken'
import User from '../model/user_model.js'

export const protect = async (req, res, next) => {
    try {
        const auth = req.headers.authorization
        if (!auth?.startsWith('Bearer '))
            return res.status(401).json({ success: false, message: 'No token' })

        const decoded = jwt.verify(auth.split(' ')[1], process.env.JWT_SECRET)
        const user = await User.findById(decoded.id)
        if (!user || user.is_deleted)
            return res.status(401).json({ success: false, message: 'Invalid user' })

        req.user = { id: user._id, role: user.role }
        next()
    } catch {
        return res.status(401).json({ success: false, message: 'Invalid token' })
    }
}
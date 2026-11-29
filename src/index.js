import express from 'express'
import cors from 'cors'
import dotenv from 'dotenv'
import mongoose from 'mongoose'
import helmet from 'helmet'
import { rateLimit } from 'express-rate-limit'
import { router } from './routes/user_routes.js'

dotenv.config({ quiet: true })

const app = express()
const port = process.env.PORT || 8080

app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" }, }))

app.use(cors());

app.use(express.json({ limit: "10kb" }))

app.use(express.urlencoded({ extended: true, limit: "10kb" }));

const limiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, message: 'Too many requests. Please try again later.' }
})
app.use(limiter)

mongoose.connect(process.env.MongoDB_URL)
    .then(() => console.log('Database is connected successfully...'))
    .catch((e) => console.log('Database is not connected...', e.message))

app.use('/api', router)

app.use((req, res)=>{ res.status(404).send({status:false, success:false, msg:'Invalid URL...'}) })

app.listen(port, () => console.log(`Server is Running on - http://localhost:${port}`))



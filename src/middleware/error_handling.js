export const all_error = (err, res) => {
    const name = err?.name
    const msg = err?.message || 'Something went wrong'

    if (name === 'ValidationError') return res.status(400).send({ status: false, msg })
    if (name === 'CastError') return res.status(400).send({ status: false, msg: 'Invalid MongoDB ID' })
    if (name === 'MongoServerError' && err.code === 11000) return res.status(409).send({ status: false, msg: `${Object.keys(err.keyValue || {})[0]} already exists` })
    if (name === 'JsonWebTokenError') return res.status(401).send({ status: false, msg: 'Invalid token' })
    if (name === 'TokenExpiredError') return res.status(401).send({ status: false, msg: 'Token expired' })
    if (name === 'MongooseError' || name === 'MongoNetworkError') return res.status(503).send({ status: false, msg: 'Database unavailable' })
    if (name === 'SyntaxError') return res.status(400).send({ status: false, msg: 'Invalid JSON body' })

    return res.status(err?.status || 500).send({ status: false, msg })
}
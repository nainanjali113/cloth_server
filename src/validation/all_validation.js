export const validName = (value) => {
    const nameRegex = /^[a-zA-Z ]{2,50}$/
    return nameRegex.test(value)
}

export const validEmail = (value) => {
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/
    return emailRegex.test(value)
}

export const validPassword = (value) => {
    const passwordRegex = /^[A-Za-z]+@[0-9]{2}$/;
    return passwordRegex.test(value)
}
// console.log(validPassword("Anjani@01")); // true

export const validGender = (value) => {
    const genderRegex = /^(male|female|other)$/i
    return genderRegex.test(value)
}

export const validOTP = (v) => {
    if (v === null || v === undefined || v === '') return true
    return /^\d{6}$/.test(String(v))
}

// export const validMobile = (value) => {
//     const mobileRegex = /^[6-9]\d{9}$/
//     return mobileRegex.test(value)
// }

export const validPincode = (value) => {
    const pincodeRegex = /^[1-9][0-9]{5}$/
    return pincodeRegex.test(value)
}







package com.sukisu.nova.adb

open class AdbException : Exception {
    constructor(cause: Throwable) : super(cause)
    constructor(message: String) : super(message)
    constructor()
}

class AdbInvalidPairingCodeException : AdbException("配对码错误或已过期")

class AdbAuthPendingException(message: String) : AdbException(message)

class AdbKeyException(cause: Throwable) : AdbException(cause)

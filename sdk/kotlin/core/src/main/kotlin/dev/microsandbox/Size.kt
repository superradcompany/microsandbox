package dev.microsandbox

/**
 * Strongly typed binary size in mebibytes (1 MiB = 1024 × 1024 bytes),
 * matching `@microsandbox/types/size`.
 */
data class Mebibytes(val value: Int) : Comparable<Mebibytes> {
    init {
        require(value >= 0) { "Mebibytes must be non-negative, got $value" }
    }

    /** Size in bytes (`value * 1024 * 1024`). */
    val bytes: Long
        get() = value.toLong() * 1024L * 1024L

    fun toInt(): Int = value

    operator fun plus(other: Mebibytes): Mebibytes = Mebibytes(Math.addExact(value, other.value))

    operator fun minus(other: Mebibytes): Mebibytes {
        val diff = value - other.value
        require(diff >= 0) { "Resulting size cannot be negative ($value - ${other.value})" }
        return Mebibytes(diff)
    }

    override fun compareTo(other: Mebibytes): Int = value.compareTo(other.value)

    override fun toString(): String = "${value}MiB"
}

/** Convert kibibytes to [Mebibytes] (integer division by 1024, matching `KiB(n)`). */
fun KiB(n: Int): Mebibytes {
    require(n >= 0) { "KiB must be non-negative, got $n" }
    return Mebibytes(n / 1024)
}

/** Construct [Mebibytes] from a MiB count. */
fun MiB(n: Int): Mebibytes = Mebibytes(n)

/** Convert gibibytes to [Mebibytes] (`n * 1024`). */
fun GiB(n: Int): Mebibytes {
    require(n >= 0) { "GiB must be non-negative, got $n" }
    return Mebibytes(Math.multiplyExact(n, 1024))
}

/** Convert tebibytes to [Mebibytes] (`n * 1024 * 1024`). */
fun TiB(n: Int): Mebibytes {
    require(n >= 0) { "TiB must be non-negative, got $n" }
    return Mebibytes(Math.multiplyExact(n, 1024 * 1024))
}

val Int.KiB: Mebibytes get() = KiB(this)
val Int.MiB: Mebibytes get() = MiB(this)
val Int.GiB: Mebibytes get() = GiB(this)
val Int.TiB: Mebibytes get() = TiB(this)

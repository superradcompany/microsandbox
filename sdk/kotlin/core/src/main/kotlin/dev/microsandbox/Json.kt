package dev.microsandbox

import java.nio.charset.StandardCharsets

/**
 * Self-contained JSON AST, parser, and serializer used for the `msb.v1` wire
 * protocol without requiring reflection or extra compiler plugins.
 */
sealed interface JsonValue {
    fun toJsonString(): String = JsonCodec.encode(this)
}

data object JsonNull : JsonValue

data class JsonBool(val value: Boolean) : JsonValue

data class JsonNumber(
    val value: Double,
    val isIntegral: Boolean = false,
    val longValue: Long = value.toLong(),
) : JsonValue {
    constructor(value: Int) : this(value.toDouble(), isIntegral = true, longValue = value.toLong())
    constructor(value: Long) : this(value.toDouble(), isIntegral = true, longValue = value)

    fun asInt(): Int = if (isIntegral) longValue.toInt() else value.toInt()
    fun asLong(): Long = if (isIntegral) longValue else value.toLong()
    fun asDouble(): Double = value
}

data class JsonString(val value: String) : JsonValue

data class JsonArray(val elements: List<JsonValue>) : JsonValue, List<JsonValue> by elements {
    companion object {
        val EMPTY: JsonArray = JsonArray(emptyList())
    }
}

data class JsonObject(val fields: Map<String, JsonValue>) : JsonValue, Map<String, JsonValue> by fields {
    fun string(key: String): String? = (fields[key] as? JsonString)?.value
    fun requireString(key: String): String =
        string(key) ?: throw ProtocolException("missing required string field '$key'")

    fun bool(key: String): Boolean? = (fields[key] as? JsonBool)?.value
    fun int(key: String): Int? = (fields[key] as? JsonNumber)?.asInt()
    fun long(key: String): Long? = (fields[key] as? JsonNumber)?.asLong()
    fun double(key: String): Double? = (fields[key] as? JsonNumber)?.asDouble()
    fun obj(key: String): JsonObject? = fields[key] as? JsonObject
    fun array(key: String): JsonArray? = fields[key] as? JsonArray

    fun stringMap(key: String): Map<String, String> {
        val o = obj(key) ?: return emptyMap()
        val out = LinkedHashMap<String, String>(o.size)
        for ((k, v) in o.fields) {
            if (v is JsonString) out[k] = v.value
        }
        return out
    }

    fun stringList(key: String): List<String> {
        val a = array(key) ?: return emptyList()
        return a.elements.mapNotNull { (it as? JsonString)?.value }
    }

    companion object {
        val EMPTY: JsonObject = JsonObject(emptyMap())
    }
}

class JsonObjectBuilder {
    private val map = LinkedHashMap<String, JsonValue>()

    fun put(key: String, value: JsonValue) {
        map[key] = value
    }

    fun put(key: String, value: String) {
        map[key] = JsonString(value)
    }

    fun put(key: String, value: Boolean) {
        map[key] = JsonBool(value)
    }

    fun put(key: String, value: Int) {
        map[key] = JsonNumber(value)
    }

    fun put(key: String, value: Long) {
        map[key] = JsonNumber(value)
    }

    fun put(key: String, value: Double) {
        map[key] = JsonNumber(value)
    }

    fun putNull(key: String) {
        map[key] = JsonNull
    }

    fun putIfNotNull(key: String, value: String?) {
        if (value != null) map[key] = JsonString(value)
    }

    fun putIfNotNull(key: String, value: Int?) {
        if (value != null) map[key] = JsonNumber(value)
    }

    fun putIfNotNull(key: String, value: Long?) {
        if (value != null) map[key] = JsonNumber(value)
    }

    fun putIfNotNull(key: String, value: Boolean?) {
        if (value != null) map[key] = JsonBool(value)
    }

    fun putIfNotNull(key: String, value: JsonValue?) {
        if (value != null) map[key] = value
    }

    fun putStringMap(key: String, entries: Map<String, String>) {
        val nested = LinkedHashMap<String, JsonValue>(entries.size)
        for ((k, v) in entries) nested[k] = JsonString(v)
        map[key] = JsonObject(nested)
    }

    fun putStringList(key: String, values: List<String>) {
        map[key] = JsonArray(values.map { JsonString(it) })
    }

    fun putIntList(key: String, values: List<Int>) {
        map[key] = JsonArray(values.map { JsonNumber(it) })
    }

    fun build(): JsonObject = JsonObject(LinkedHashMap(map))
}

fun jsonObject(block: JsonObjectBuilder.() -> Unit): JsonObject =
    JsonObjectBuilder().apply(block).build()

fun jsonArray(vararg elements: JsonValue): JsonArray = JsonArray(elements.toList())

fun jsonArrayOfStrings(values: Iterable<String>): JsonArray =
    JsonArray(values.map { JsonString(it) })

/** RFC 8259 JSON encoder and parser. */
object JsonCodec {
    fun encode(value: JsonValue): String {
        val sb = StringBuilder()
        writeValue(value, sb)
        return sb.toString()
    }

    fun parse(input: String): JsonValue {
        val parser = Parser(input)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw ProtocolException("unexpected trailing JSON character at index ${parser.index}")
        }
        return value
    }

    fun parseObject(input: String): JsonObject {
        val parsed = parse(input)
        return parsed as? JsonObject
            ?: throw ProtocolException("expected JSON object, got ${parsed::class.simpleName}")
    }

    private fun writeValue(value: JsonValue, sb: StringBuilder) {
        when (value) {
            is JsonNull -> sb.append("null")
            is JsonBool -> sb.append(if (value.value) "true" else "false")
            is JsonNumber -> {
                if (value.isIntegral) {
                    sb.append(value.longValue)
                } else {
                    val d = value.value
                    if (d.isNaN() || d.isInfinite()) {
                        sb.append("null")
                    } else if (d % 1.0 == 0.0 && d >= Long.MIN_VALUE.toDouble() && d <= Long.MAX_VALUE.toDouble()) {
                        sb.append(d.toLong())
                    } else {
                        sb.append(d)
                    }
                }
            }
            is JsonString -> writeString(value.value, sb)
            is JsonArray -> {
                sb.append('[')
                value.elements.forEachIndexed { idx, elem ->
                    if (idx > 0) sb.append(',')
                    writeValue(elem, sb)
                }
                sb.append(']')
            }
            is JsonObject -> {
                sb.append('{')
                var first = true
                for ((k, v) in value.fields) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(k, sb)
                    sb.append(':')
                    writeValue(v, sb)
                }
                sb.append('}')
            }
        }
    }

    private fun writeString(s: String, sb: StringBuilder) {
        sb.append('"')
        for (i in 0 until s.length) {
            when (val c = s[i]) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (c.code < 0x20) {
                        sb.append("\\u")
                        sb.append(c.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(c)
                    }
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val src: String) {
        var index: Int = 0

        fun isAtEnd(): Boolean = index >= src.length

        fun skipWhitespace() {
            while (index < src.length) {
                when (src[index]) {
                    ' ', '\t', '\r', '\n' -> index++
                    else -> return
                }
            }
        }

        fun parseValue(): JsonValue {
            skipWhitespace()
            if (isAtEnd()) throw ProtocolException("unexpected end of JSON input")
            return when (src[index]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> JsonString(parseString())
                't' -> parseLiteral("true", JsonBool(true))
                'f' -> parseLiteral("false", JsonBool(false))
                'n' -> parseLiteral("null", JsonNull)
                '-', in '0'..'9' -> parseNumber()
                else -> throw ProtocolException("unexpected JSON token '${src[index]}' at index $index")
            }
        }

        private fun parseLiteral(expected: String, result: JsonValue): JsonValue {
            if (src.startsWith(expected, index)) {
                index += expected.length
                return result
            }
            throw ProtocolException("invalid JSON literal at index $index")
        }

        private fun parseObject(): JsonObject {
            index++ // '{'
            skipWhitespace()
            if (!isAtEnd() && src[index] == '}') {
                index++
                return JsonObject.EMPTY
            }
            val map = LinkedHashMap<String, JsonValue>()
            while (true) {
                skipWhitespace()
                if (isAtEnd() || src[index] != '"') {
                    throw ProtocolException("expected string key in JSON object at index $index")
                }
                val key = parseString()
                skipWhitespace()
                if (isAtEnd() || src[index] != ':') {
                    throw ProtocolException("expected ':' after object key at index $index")
                }
                index++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (isAtEnd()) throw ProtocolException("unterminated JSON object")
                when (src[index]) {
                    ',' -> index++
                    '}' -> {
                        index++
                        return JsonObject(map)
                    }
                    else -> throw ProtocolException("expected ',' or '}' in JSON object at index $index")
                }
            }
        }

        private fun parseArray(): JsonArray {
            index++ // '['
            skipWhitespace()
            if (!isAtEnd() && src[index] == ']') {
                index++
                return JsonArray.EMPTY
            }
            val list = ArrayList<JsonValue>()
            while (true) {
                list.add(parseValue())
                skipWhitespace()
                if (isAtEnd()) throw ProtocolException("unterminated JSON array")
                when (src[index]) {
                    ',' -> index++
                    ']' -> {
                        index++
                        return JsonArray(list)
                    }
                    else -> throw ProtocolException("expected ',' or ']' in JSON array at index $index")
                }
            }
        }

        private fun parseString(): String {
            index++ // opening '"'
            val sb = StringBuilder()
            while (index < src.length) {
                val c = src[index++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (index >= src.length) throw ProtocolException("unterminated escape in JSON string")
                        when (val esc = src[index++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (index + 4 > src.length) {
                                    throw ProtocolException("incomplete \\u escape in JSON string")
                                }
                                val hex = src.substring(index, index + 4)
                                val codeUnit = hex.toIntOrNull(16)
                                    ?: throw ProtocolException("invalid \\u escape '$hex'")
                                sb.append(codeUnit.toChar())
                                index += 4
                            }
                            else -> throw ProtocolException("invalid JSON escape '\\$esc'")
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw ProtocolException("unterminated JSON string")
        }

        private fun parseNumber(): JsonNumber {
            val start = index
            var isFloat = false
            if (src[index] == '-') index++
            val digitsStart = index
            while (index < src.length && src[index] in '0'..'9') index++
            if (index == digitsStart) throw ProtocolException("invalid JSON number at index $start")
            if (index < src.length && src[index] == '.') {
                isFloat = true
                index++
                val fracStart = index
                while (index < src.length && src[index] in '0'..'9') index++
                if (index == fracStart) throw ProtocolException("invalid JSON fractional number at index $start")
            }
            if (index < src.length && (src[index] == 'e' || src[index] == 'E')) {
                isFloat = true
                index++
                if (index < src.length && (src[index] == '+' || src[index] == '-')) index++
                val expStart = index
                while (index < src.length && src[index] in '0'..'9') index++
                if (index == expStart) throw ProtocolException("invalid JSON exponent at index $start")
            }
            val raw = src.substring(start, index)
            if (!isFloat) {
                val longVal = raw.toLongOrNull()
                if (longVal != null) {
                    return JsonNumber(longVal)
                }
            }
            val doubleVal = raw.toDoubleOrNull()
                ?: throw ProtocolException("invalid JSON number '$raw'")
            return JsonNumber(doubleVal)
        }
    }
}

/** Pure-Kotlin RFC 4648 Base64 codec (no platform dependency). */
object Base64Codec {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) this[ALPHABET[i].code] = i
    }

    fun encode(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset): String {
        if (length <= 0) return ""
        val out = StringBuilder(((length + 2) / 3) * 4)
        var i = offset
        val end = offset + length
        while (i < end) {
            val b0 = bytes[i].toInt() and 0xFF
            val hasB1 = i + 1 < end
            val hasB2 = i + 2 < end
            val b1 = if (hasB1) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) bytes[i + 2].toInt() and 0xFF else 0
            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out.append(ALPHABET[(triple ushr 18) and 0x3F])
            out.append(ALPHABET[(triple ushr 12) and 0x3F])
            out.append(if (hasB1) ALPHABET[(triple ushr 6) and 0x3F] else '=')
            out.append(if (hasB2) ALPHABET[triple and 0x3F] else '=')
            i += 3
        }
        return out.toString()
    }

    fun encodeUtf8(text: String): String = encode(text.toByteArray(StandardCharsets.UTF_8))

    fun decode(input: String): ByteArray {
        if (input.isEmpty()) return ByteArray(0)
        val out = ByteArray((input.length * 3) / 4 + 3)
        var outLen = 0
        var buf = 0
        var bits = 0
        for (i in 0 until input.length) {
            val c = input[i]
            if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue
            val code = c.code
            val v = if (code < 128) DECODE_TABLE[code] else -1
            if (v < 0) throw ProtocolException("invalid base64 character '$c'")
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[outLen++] = ((buf ushr bits) and 0xFF).toByte()
            }
        }
        return out.copyOf(outLen)
    }
}

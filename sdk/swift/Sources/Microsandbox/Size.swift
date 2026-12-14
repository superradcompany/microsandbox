import Foundation

/// A size value expressed in mebibytes (1 MiB = 1,048,576 bytes).
public struct Mebibytes: Sendable, Hashable, Comparable, Codable, ExpressibleByIntegerLiteral, CustomStringConvertible {
    /// Raw mebibyte count.
    public let rawValue: Int

    /// Convenience alias for `rawValue`.
    public var mib: Int { rawValue }

    /// Exact byte count (`rawValue * 1024 * 1024`).
    public var bytes: Int64 { Int64(rawValue) * 1024 * 1024 }

    public init(_ mib: Int) {
        self.rawValue = mib
    }

    public init(integerLiteral value: Int) {
        self.rawValue = value
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.rawValue = try container.decode(Int.self)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public static func < (lhs: Mebibytes, rhs: Mebibytes) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var description: String {
        "\(rawValue) MiB"
    }
}

/// Binary size constructors returning ``Mebibytes``.
public enum Size: Sendable {
    /// Convert kibibytes (`KiB`) to mebibytes (`n / 1024`).
    public static func kib(_ n: Int) -> Mebibytes {
        Mebibytes(n / 1024)
    }

    /// Construct mebibytes (`MiB`).
    public static func mib(_ n: Int) -> Mebibytes {
        Mebibytes(n)
    }

    /// Convert gibibytes (`GiB`) to mebibytes (`n * 1024`).
    public static func gib(_ n: Int) -> Mebibytes {
        Mebibytes(n * 1024)
    }

    /// Convert tebibytes (`TiB`) to mebibytes (`n * 1024 * 1024`).
    public static func tib(_ n: Int) -> Mebibytes {
        Mebibytes(n * 1024 * 1024)
    }
}

/// Convenience `Int` size properties (`256.mib`, `2.gib`).
public extension Int {
    var kib: Mebibytes { Size.kib(self) }
    var mib: Mebibytes { Size.mib(self) }
    var gib: Mebibytes { Size.gib(self) }
    var tib: Mebibytes { Size.tib(self) }
}

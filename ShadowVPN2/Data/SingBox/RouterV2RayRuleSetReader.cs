using System.Net;
using System.Text;

namespace ShadowVPN2.Data.SingBox;

internal static class RouterV2RayRuleSetReader {
    internal static Dictionary<string, RouterV2RayRuleSetCategory> Read(ReadOnlySpan<byte> bytes, bool geoSite) {
        var categories = new Dictionary<string, RouterV2RayRuleSetCategory>(StringComparer.OrdinalIgnoreCase);
        var list = new ProtobufReader(bytes);
        while (list.MoveNext()) {
            if (list.Field != 1) continue;
            var category = new ProtobufReader(list.Bytes);
            var name = string.Empty;
            var entries = new List<RouterV2RayRuleSetEntry>();
            var invert = false;
            while (category.MoveNext()) {
                switch (category.Field) {
                    case 1: name = Encoding.UTF8.GetString(category.Bytes); break;
                    case 2: entries.Add(ReadEntry(category.Bytes, geoSite)); break;
                    case 3 when !geoSite: invert = category.Number != 0; break;
                }
            }

            if (name.Length == 0 ||
                !categories.TryAdd(name.ToLowerInvariant(), new RouterV2RayRuleSetCategory(entries, invert)))
                throw new InvalidDataException("V2Ray database contains an empty or duplicate category name");
        }

        if (categories.Count == 0) throw new InvalidDataException("V2Ray database has no categories");
        return categories;
    }

    private static RouterV2RayRuleSetEntry ReadEntry(ReadOnlySpan<byte> bytes, bool geoSite) {
        var reader = new ProtobufReader(bytes);
        var number = 0UL;
        ReadOnlySpan<byte> value = default;
        List<string>? attributes = null;
        while (reader.MoveNext()) {
            if (reader.Field == (geoSite ? 1UL : 2UL)) number = reader.Number;
            if (reader.Field == (geoSite ? 2UL : 1UL)) value = reader.Bytes;
            if (geoSite && reader.Field == 3) {
                var attribute = new ProtobufReader(reader.Bytes);
                while (attribute.MoveNext()) {
                    if (attribute.Field == 1) (attributes ??= []).Add(Encoding.UTF8.GetString(attribute.Bytes));
                }
            }
        }

        if (!geoSite) {
            if (value.Length is not (4 or 16) || number > (ulong)value.Length * 8)
                throw new InvalidDataException("Invalid CIDR in V2Ray database");
            return new RouterV2RayRuleSetEntry(RouterV2RayMatchKind.IpCidr, $"{new IPAddress(value)}/{number}", []);
        }

        if (value.IsEmpty) throw new InvalidDataException("Empty domain in V2Ray database");
        var kind = number switch {
            0 => RouterV2RayMatchKind.DomainKeyword,
            1 => RouterV2RayMatchKind.DomainRegex,
            2 => RouterV2RayMatchKind.DomainSuffix,
            3 => RouterV2RayMatchKind.Domain,
            _ => throw new InvalidDataException("Unknown V2Ray domain matcher")
        };
        return new RouterV2RayRuleSetEntry(kind, Encoding.UTF8.GetString(value), attributes is null ? [] : attributes);
    }

    private ref struct ProtobufReader(ReadOnlySpan<byte> bytes) {
        private ReadOnlySpan<byte> remaining = bytes;
        public ulong Field { get; private set; }
        public ulong Number { get; private set; }
        public ReadOnlySpan<byte> Bytes { get; private set; }

        public bool MoveNext() {
            if (remaining.IsEmpty) return false;
            var key = ReadVarint();
            Field = key >> 3;
            Number = 0;
            Bytes = default;
            if (Field == 0) throw new InvalidDataException("Invalid protobuf field number");
            switch (key & 7) {
                case 0: Number = ReadVarint(); break;
                case 1: ReadBytes(8); break;
                case 2: Bytes = ReadBytes(ReadVarint()); break;
                case 5: ReadBytes(4); break;
                default: throw new InvalidDataException("Unsupported protobuf wire type");
            }

            return true;
        }

        private ulong ReadVarint() {
            ulong result = 0;
            for (var shift = 0; shift <= 63; shift += 7) {
                var value = ReadBytes(1)[0];
                if (shift == 63 && value > 1) break;
                result |= (ulong)(value & 127) << shift;
                if (value < 128) return result;
            }

            throw new InvalidDataException("Invalid protobuf varint");
        }

        private ReadOnlySpan<byte> ReadBytes(ulong size) {
            if (size > (ulong)remaining.Length) throw new InvalidDataException("Truncated protobuf field");
            var result = remaining[..(int)size];
            remaining = remaining[(int)size..];
            return result;
        }
    }
}
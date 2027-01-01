// Records vectors.tsv from Keycloak 26.5.3's own marshallers (record.sh). Each message gets a stimulus built from its
// ProtoStream descriptor by a fixed rule (the same rule `sample()` follows in src/marshalling/message.rs), which the
// real marshaller reads into Keycloak's Java object and writes again. What is recorded is what Java wrote.
//
// Columns: message, variant, body (hex), the object as WrappedMessage (hex), the object's hashCode ("-" where the
// class keeps Object's).
//
// With a second argument it also reads written.tsv (message, variant, WrappedMessage in hex: what the Rust encoder
// wrote for values built in Rust) and requires each object to equal, field by field, the one Java reads from the
// stimulus of that message and variant.

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.infinispan.protostream.ProtobufUtil;
import org.infinispan.protostream.SerializationContext;
import org.infinispan.protostream.TagWriter;
import org.infinispan.protostream.descriptors.Descriptor;
import org.infinispan.protostream.descriptors.EnumDescriptor;
import org.infinispan.protostream.descriptors.FieldDescriptor;
import org.infinispan.protostream.descriptors.MapDescriptor;
import org.infinispan.protostream.descriptors.Type;
import org.infinispan.protostream.types.java.CommonTypesSchema;
import org.keycloak.marshalling.KeycloakModelSchema;

public class Record {
    static SerializationContext ctx;

    /** The content of a WrappedMessage field: Java casts it to the type the field holds. */
    static String wrappedSample(FieldDescriptor field) {
        return field.getName().equals("entityPS") ? "keycloak.UserSessionEntity" : "keycloak.ClientAddedEvent";
    }

    public static void main(String[] args) throws Exception {
        ctx = ProtobufUtil.newSerializationContext();
        var common = new CommonTypesSchema();
        common.registerSchema(ctx);
        common.registerMarshallers(ctx);
        KeycloakModelSchema.INSTANCE.registerSchema(ctx);
        KeycloakModelSchema.INSTANCE.registerMarshallers(ctx);

        var file = ctx.getFileDescriptors().get("KeycloakModelSchema.proto");
        if (file == null) {
            throw new IllegalStateException("no schema file in " + ctx.getFileDescriptors().keySet());
        }
        var messages = new ArrayList<>(file.getMessageTypes());
        messages.sort(Comparator.comparing(Descriptor::getTypeId));
        var out = new StringBuilder();
        for (var message : messages) {
            record(out, message, "sample", null);
            record(out, message, "empty", null);
            record(out, message, "edge", null);
            if (message.getFields().size() > 1) {
                for (var field : message.getFields()) {
                    record(out, message, "without-" + field.getName(), field.getName());
                }
            }
        }
        Files.writeString(Path.of(args[0]), out, StandardCharsets.UTF_8);
        System.out.println(messages.size() + " messages");
        if (args.length > 1) {
            readBack(messages, Path.of(args[1]));
        }
    }

    static void readBack(List<Descriptor> messages, Path written) throws Exception {
        int samples = 0;
        int different = 0;
        for (var line : Files.readAllLines(written)) {
            var columns = line.split("\t");
            var message = messages.stream().filter(m -> m.getName().equals(columns[0])).findFirst().orElseThrow();
            var variant = columns[1];
            Object expected = ProtobufUtil.fromWrappedByteArray(ctx,
                    wrapped(message.getTypeId(), body(message, variant)));
            Object actual = ProtobufUtil.fromWrappedByteArray(ctx, HexFormat.of().parseHex(columns[2]));
            // Java gives a wrapper without a version a random one on every read.
            var skip = message.getName().equals("SessionEntityWrapper") && variant.equals("empty") ? "version" : null;
            var difference = difference(message.getName(), expected, actual, skip);
            if (difference != null) {
                System.out.println(message.getName() + " " + variant + ": differs at " + difference);
                different++;
            }
            if (variant.equals("sample")) {
                samples++;
            }
        }
        if (different > 0 || samples != messages.size()) {
            throw new AssertionError(different + " objects differ, " + samples + " samples read");
        }
        System.out.println("read back: " + samples + " samples and the empty values are equal");
    }

    /** Where two decoded objects differ, or null. Not `equals`, which many of Keycloak's classes limit to an id. */
    static String difference(String at, Object a, Object b, String skip) throws Exception {
        if (a == b) {
            return null;
        }
        if (a == null || b == null || a.getClass() != b.getClass()) {
            return at;
        }
        if (a instanceof Map<?, ?> left) {
            var right = (Map<?, ?>) b;
            if (!left.keySet().equals(right.keySet())) {
                return at + " keys";
            }
            for (var entry : left.entrySet()) {
                var found = difference(at + "[" + entry.getKey() + "]", entry.getValue(), right.get(entry.getKey()), null);
                if (found != null) {
                    return found;
                }
            }
            return null;
        }
        if (a instanceof Iterable<?> left) {
            var x = left.iterator();
            var y = ((Iterable<?>) b).iterator();
            while (x.hasNext() && y.hasNext()) {
                var found = difference(at + "[]", x.next(), y.next(), null);
                if (found != null) {
                    return found;
                }
            }
            return x.hasNext() || y.hasNext() ? at + " size" : null;
        }
        if (a instanceof byte[] left) {
            return java.util.Arrays.equals(left, (byte[]) b) ? null : at;
        }
        if (a instanceof java.util.concurrent.atomic.AtomicInteger || a instanceof java.util.concurrent.atomic.AtomicLong) {
            return a.toString().equals(b.toString()) ? null : at;
        }
        if (a instanceof java.util.concurrent.atomic.AtomicReference<?> left) {
            return difference(at, left.get(), ((java.util.concurrent.atomic.AtomicReference<?>) b).get(), null);
        }
        if (a.getClass().getName().startsWith("java.") || a instanceof Enum<?>) {
            return Objects.equals(a, b) ? null : at;
        }
        for (Class<?> type = a.getClass(); type != Object.class; type = type.getSuperclass()) {
            for (Field field : type.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers()) || field.getName().equals(skip)) {
                    continue;
                }
                field.setAccessible(true);
                var found = difference(at + "." + field.getName(), field.get(a), field.get(b), null);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    static void record(StringBuilder out, Descriptor message, String variant, String omit) throws Exception {
        byte[] stimulus = body(message, variant, omit);
        var line = message.getName() + '\t' + variant + '\t';
        try {
            byte[] wrapped = wrapped(message.getTypeId(), stimulus);
            Object object = ProtobufUtil.fromWrappedByteArray(ctx, wrapped);
            byte[] written = ProtobufUtil.toByteArray(ctx, object);
            byte[] rewrapped = ProtobufUtil.toWrappedByteArray(ctx, object);
            boolean overrides = object.getClass().getMethod("hashCode").getDeclaringClass() != Object.class;
            var hex = HexFormat.of();
            // Before any of the line is appended: a class's hashCode may throw on what its reader accepted.
            var hash = overrides ? Integer.toString(object.hashCode()) : "-";
            out.append(line).append(hex.formatHex(written)).append('\t').append(hex.formatHex(rewrapped)).append('\t')
                    .append(hash).append('\n');
            if (written.length != stimulus.length) {
                System.out.println(message.getName() + " " + variant + ": Java wrote " + written.length
                        + " bytes for a stimulus of " + stimulus.length);
            }
        } catch (Exception | LinkageError e) {
            System.out.println(message.getName() + " " + variant + ": " + e);
        }
    }

    interface Fields {
        void write(TagWriter w) throws Exception;
    }

    static byte[] bytes(Fields fields) throws Exception {
        var out = new ByteArrayOutputStream();
        var w = org.infinispan.protostream.impl.TagWriterImpl.newInstance(ctx, out);
        fields.write(w);
        w.flush();
        return out.toByteArray();
    }

    static byte[] wrapped(int typeId, byte[] body) throws Exception {
        return bytes(w -> {
            w.writeUInt32(19, typeId);
            w.writeBytes(17, body);
        });
    }

    static byte[] body(Descriptor message, String variant) throws Exception {
        return body(message, variant, null);
    }

    static byte[] body(Descriptor message, String variant, String omit) throws Exception {
        if (variant.equals("empty")) {
            return new byte[0];
        }
        boolean edge = variant.equals("edge");
        var fields = new ArrayList<>(message.getFields());
        fields.sort(Comparator.comparingInt(FieldDescriptor::getNumber));
        return bytes(w -> {
            for (var field : fields) {
                if (field.getName().equals(omit)) {
                    continue;
                }
                if (field.isMap()) {
                    map(w, (MapDescriptor) field, edge);
                } else if (field.isRepeated()) {
                    if (field.getType() == Type.STRING) {
                        var values = edge ? List.of("b", "a", "") : List.of(field.getName() + "-1");
                        for (var value : values) {
                            w.writeString(field.getNumber(), value);
                        }
                    } else {
                        for (int i = 0; i < (edge ? 2 : 1); i++) {
                            value(w, field, field.getNumber(), field.getName(), edge);
                        }
                    }
                } else {
                    value(w, field, field.getNumber(), field.getName(), edge);
                }
            }
        });
    }

    static void map(TagWriter w, MapDescriptor field, boolean edge) throws Exception {
        var keys = edge ? List.of("z", "a", "") : List.of(field.getName() + "-key");
        for (var key : keys) {
            var entry = bytes(e -> {
                e.writeString(1, key);
                value(e, field, 2, field.getName() + "-value", edge);
            });
            w.writeBytes(field.getNumber(), entry);
        }
    }

    /** One value of the field's type, written as field `number`. */
    static void value(TagWriter w, FieldDescriptor field, int number, String text, boolean edge) throws Exception {
        int n = field.getNumber();
        switch (field.getType()) {
            case STRING -> w.writeString(number, !edge ? text : n % 2 == 1 ? "" : "ü€😀".repeat(40));
            case INT32 -> w.writeInt32(number, edge ? -n : n * 1000 + 7);
            case INT64 -> w.writeInt64(number, edge ? Long.MIN_VALUE + n : n * 10_000_000_000L + 3);
            case BOOL -> w.writeBool(number, !edge);
            case ENUM -> w.writeEnum(number, enumNumber(field.getEnumType(), edge));
            case MESSAGE -> w.writeBytes(number, nested(field, edge));
            default -> throw new IllegalStateException(field.getName() + ": " + field.getType());
        }
    }

    static int enumNumber(EnumDescriptor type, boolean first) {
        var values = type.getValues();
        return values.get(first ? 0 : values.size() - 1).getNumber();
    }

    static byte[] nested(FieldDescriptor field, boolean edge) throws Exception {
        var type = field.getMessageType();
        return switch (type.getFullName()) {
            case "org.infinispan.protostream.commons.UUID" -> bytes(u -> {
                u.writeFixed64(3, edge ? -1L : 0x0123456789abcdefL);
                u.writeFixed64(4, edge ? Long.MIN_VALUE : 0xfedcba9876543210L);
            });
            case "org.infinispan.protostream.WrappedMessage" -> {
                var content = ctx.getMessageDescriptor(wrappedSample(field));
                yield wrapped(content.getTypeId(), body(content, "sample"));
            }
            default -> body(type, edge ? "edge" : "sample");
        };
    }
}

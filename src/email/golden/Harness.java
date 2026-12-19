// Renders email vectors with Keycloak 26.5.3's own classes, on the oracle image:
// `FreeMarkerEmailTemplateProvider` over `DefaultFreeMarkerProvider`, `KeycloakSanitizerMethod` and the image's
// `keycloak`/`base` email themes (`ClassLoaderTheme` in `DefaultThemeManager$ExtendingTheme`), with the session,
// context, realm, user and organization as dynamic proxies answering what the provider asks. Also dumps the JDK's
// locale data the mails depend on (`DateFormat` SHORT/SHORT, day periods, digits, number symbols).
//
// Build and run (see src/email/templates.rs, "Vectors"):
//   javac --release 21 -cp '<image lib/lib/main>/*:<image lib/lib/boot>/*' -d out Harness.java
//   docker run --rm -v $PWD:/h -v out:/c --entrypoint java quay.io/keycloak/keycloak:26.5.3 \
//     -cp '/opt/keycloak/lib/lib/main/*:/opt/keycloak/lib/lib/boot/*:/c' Harness /h/cases.json /h/vectors.json /h/locales.json

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.enterprise.context.ContextNotActiveException;
import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.text.DateFormat;
import java.text.DateFormatSymbols;
import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.text.MessageFormat;
import java.text.NumberFormat;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.email.freemarker.FreeMarkerEmailTemplateProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.keycloak.theme.ClassLoaderTheme;
import org.keycloak.theme.freemarker.FreeMarkerProvider;
import org.keycloak.theme.KeycloakSanitizerMethod;
import org.keycloak.theme.Theme;
import org.keycloak.models.ThemeManager;
import org.keycloak.theme.freemarker.DefaultFreeMarkerProvider;
import org.keycloak.userprofile.UserProfileProvider;

public class Harness {

    static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, InvocationHandler h) {
        return (T) Proxy.newProxyInstance(Harness.class.getClassLoader(), new Class<?>[] {type}, h);
    }

    static Object defaultValue(Class<?> t) {
        if (t == boolean.class) return false;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (Stream.class.isAssignableFrom(t)) return Stream.empty();
        if (Map.class.isAssignableFrom(t)) return Collections.emptyMap();
        if (List.class.isAssignableFrom(t)) return Collections.emptyList();
        if (Set.class.isAssignableFrom(t)) return Collections.emptySet();
        return null;
    }

    static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    static RealmModel realm(JsonNode r) {
        Map<String, Map<String, String>> texts = new HashMap<>();
        if (r.has("texts")) {
            r.get("texts").fields().forEachRemaining(e -> {
                Map<String, String> m = new HashMap<>();
                e.getValue().fields().forEachRemaining(t -> m.put(t.getKey(), t.getValue().asText()));
                texts.put(e.getKey(), m);
            });
        }
        return proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getName" -> text(r, "name");
            case "getId" -> "realm-id";
            case "getDisplayName" -> text(r, "displayName");
            case "isInternationalizationEnabled" -> r.path("i18n").asBoolean(false);
            case "getDefaultLocale" -> text(r, "defaultLocale");
            case "getRealmLocalizationTextsByLocale" -> texts.getOrDefault((String) a[0], Collections.emptyMap());
            case "getSmtpConfig" -> Map.of("host", "localhost", "from", "auto@keycloak.org");
            case "getSupportedLocalesStream" -> Stream.empty();
            case "hashCode" -> System.identityHashCode(p);
            case "equals" -> p == a[0];
            case "toString" -> "realm";
            default -> defaultValue(m.getReturnType());
        });
    }

    static UserModel user(JsonNode u) {
        Map<String, List<String>> attrs = new LinkedHashMap<>();
        if (u.has("attributes")) {
            u.get("attributes").fields().forEachRemaining(e -> attrs.put(e.getKey(), List.of(e.getValue().asText())));
        }
        return proxy(UserModel.class, (p, m, a) -> switch (m.getName()) {
            case "getUsername" -> text(u, "username");
            case "getFirstName" -> text(u, "firstName");
            case "getLastName" -> text(u, "lastName");
            case "getEmail" -> text(u, "email");
            case "getId" -> "user-id";
            case "getAttributes" -> attrs;
            case "getFirstAttribute" -> attrs.containsKey((String) a[0]) ? attrs.get((String) a[0]).get(0) : null;
            case "hashCode" -> System.identityHashCode(p);
            case "equals" -> p == a[0];
            case "toString" -> "user";
            default -> defaultValue(m.getReturnType());
        });
    }

    static Theme emailTheme(RealmModel realm) throws Exception {
        ClassLoader cl = Harness.class.getClassLoader();
        List<Theme> themes = List.of(
                new ClassLoaderTheme("keycloak", Theme.Type.EMAIL, cl),
                new ClassLoaderTheme("base", Theme.Type.EMAIL, cl));
        Class<?> c = Class.forName("org.keycloak.theme.DefaultThemeManager$ExtendingTheme");
        Constructor<?> k = c.getDeclaredConstructor(RealmModel.class, List.class, Set.class);
        k.setAccessible(true);
        return (Theme) k.newInstance(realm, themes, new HashSet<>());
    }

    /** One case: what the provider handed the sender, or the exception. */
    static ObjectNode render(JsonNode c) throws Exception {
        RealmModel realm = realm(c.get("realm"));
        UserModel user = c.has("user") ? user(c.get("user")) : null;
        Locale locale = Locale.forLanguageTag(c.path("locale").asText("en"));
        Theme theme = emailTheme(realm);
        ObjectNode out = JSON.createObjectNode();

        EmailSenderProvider sender = proxy(EmailSenderProvider.class, (p, m, a) -> {
            if (m.getName().equals("send")) {
                Object to = a[1];
                out.put("to", to instanceof UserModel u ? u.getEmail() : (String) to);
                out.put("subject", (String) a[2]);
                out.put("text", (String) a[3]);
                out.put("html", (String) a[4]);
                return null;
            }
            return defaultValue(m.getReturnType());
        });
        ThemeManager themes = proxy(ThemeManager.class, (p, m, a) -> m.getName().equals("getTheme") ? theme : defaultValue(m.getReturnType()));
        KeycloakContext context = proxy(KeycloakContext.class, (p, m, a) -> switch (m.getName()) {
            case "getRealm" -> realm;
            case "resolveLocale" -> locale;
            case "getUri" -> throw new ContextNotActiveException("no request");
            default -> defaultValue(m.getReturnType());
        });
        UserProfileProvider profile = proxy(UserProfileProvider.class, (p, m, a) -> m.getName().equals("getConfiguration") ? new UPConfig() : defaultValue(m.getReturnType()));
        FreeMarkerProvider freeMarker = new DefaultFreeMarkerProvider(null, new KeycloakSanitizerMethod());
        KeycloakSession session = proxy(KeycloakSession.class, (p, m, a) -> switch (m.getName()) {
            case "getProvider" -> {
                Class<?> t = (Class<?>) a[0];
                if (t == FreeMarkerProvider.class) yield freeMarker;
                if (t == EmailSenderProvider.class) yield sender;
                if (t == UserProfileProvider.class) yield profile;
                if (t == OrganizationProvider.class) yield null;
                yield null;
            }
            case "getContext" -> context;
            case "theme" -> themes;
            default -> defaultValue(m.getReturnType());
        });

        EmailTemplateProvider provider = new FreeMarkerEmailTemplateProvider(session).setRealm(realm);
        if (user != null) provider.setUser(user);
        if (c.has("requiredActions")) {
            List<String> actions = new ArrayList<>();
            c.get("requiredActions").forEach(n -> actions.add(n.asText()));
            provider.setAttribute("requiredActions", actions);
        }
        String link = text(c, "link");
        long expiration = c.path("expiration").asLong(0);
        try {
            switch (c.get("method").asText()) {
                case "sendSmtpTestEmail" -> provider.sendSmtpTestEmail(Map.of("host", "localhost", "from", "auto@keycloak.org"), user);
                case "sendVerifyEmail" -> provider.sendVerifyEmail(link, expiration);
                case "sendPasswordReset" -> provider.sendPasswordReset(link, expiration);
                case "sendExecuteActions" -> provider.sendExecuteActions(link, expiration);
                case "sendEmailUpdateConfirmation" -> provider.sendEmailUpdateConfirmation(link, expiration, text(c, "newEmail"));
                case "sendOrgInviteEmail" -> {
                    String orgName = text(c, "organization");
                    OrganizationModel org = proxy(OrganizationModel.class, (p, m, a) -> switch (m.getName()) {
                        case "getName" -> orgName;
                        case "getAlias" -> orgName;
                        case "getId" -> "org-id";
                        default -> defaultValue(m.getReturnType());
                    });
                    provider.sendOrgInviteEmail(org, link, expiration);
                }
                case "sendConfirmIdentityBrokerLink" -> {
                    JsonNode i = c.get("idp");
                    IdentityProviderModel idp = new IdentityProviderModel();
                    idp.setAlias(text(i, "alias"));
                    idp.setDisplayName(text(i, "displayName"));
                    BrokeredIdentityContext ctx = new BrokeredIdentityContext("id-1", idp);
                    ctx.setUsername(text(i, "username"));
                    provider.setAttribute(EmailTemplateProvider.IDENTITY_PROVIDER_BROKER_CONTEXT, ctx);
                    provider.sendConfirmIdentityBrokerLink(link, expiration);
                }
                case "sendEvent" -> {
                    JsonNode e = c.get("event");
                    Event event = new Event();
                    event.setType(EventType.valueOf(text(e, "type")));
                    event.setTime(e.get("time").asLong());
                    event.setIpAddress(text(e, "ip"));
                    if (e.has("details")) {
                        Map<String, String> d = new HashMap<>();
                        e.get("details").fields().forEachRemaining(f -> d.put(f.getKey(), f.getValue().asText()));
                        event.setDetails(d);
                    }
                    provider.sendEvent(event);
                }
                case "send" -> {
                    Map<String, Object> attrs = new HashMap<>();
                    c.get("attributes").fields().forEachRemaining(f -> attrs.put(f.getKey(),
                            f.getValue().isInt() ? (Object) f.getValue().asInt() : f.getValue().asText()));
                    provider.send(text(c, "subjectKey"), text(c, "template"), attrs);
                }
                default -> throw new IllegalArgumentException(c.get("method").asText());
            }
        } catch (Exception e) {
            out.removeAll();
            StringBuilder s = new StringBuilder(e.toString());
            for (Throwable t = e.getCause(); t != null; t = t.getCause()) s.append(" <- ").append(t);
            out.put("error", s.toString());
        }
        return out;
    }

    static ObjectNode locale(String tag) {
        Locale l = Locale.forLanguageTag(tag);
        ObjectNode o = JSON.createObjectNode();
        String pattern = ((SimpleDateFormat) DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT, l)).toPattern();
        o.put("pattern", pattern);
        ArrayNode ampm = o.putArray("ampm");
        for (String s : DateFormatSymbols.getInstance(l).getAmPmStrings()) ampm.add(s);
        if (pattern.contains("B")) {
            ArrayNode periods = o.putArray("dayPeriods");
            SimpleDateFormat b = new SimpleDateFormat("B", l);
            b.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
            for (int h = 0; h < 24; h++) {
                for (int m : new int[] {0, 1}) {
                    periods.add(b.format(new Date((h * 60L + m) * 60_000L)));
                }
            }
        }
        DecimalFormatSymbols sym = DecimalFormatSymbols.getInstance(l);
        o.put("zero", String.valueOf(sym.getZeroDigit()));
        o.put("grouping", String.valueOf(sym.getGroupingSeparator()));
        o.put("decimal", String.valueOf(sym.getDecimalSeparator()));
        o.put("minus", String.valueOf(sym.getMinusSign()));
        o.put("numberPattern", ((DecimalFormat) NumberFormat.getInstance(l)).toPattern());
        o.put("displayName", l.getDisplayName(l));
        ArrayNode probes = o.putArray("probes");
        for (long t : new long[] {0L, 1_791_286_325_000L, 1_704_067_199_000L, 1_700_000_000_000L, 951_782_400_000L, 1_767_225_600_000L}) {
            ObjectNode p = probes.addObject();
            p.put("millis", t);
            p.put("date", new MessageFormat("{0}", l).format(new Object[] {new Date(t)}));
        }
        ObjectNode numbers = o.putObject("numbers");
        for (Number n : new Number[] {0, 7, 1234, 1234567, -42, 1234.5}) {
            numbers.put(n.toString(), new MessageFormat("{0}", l).format(new Object[] {n}));
        }
        return o;
    }

    public static void main(String[] args) throws Exception {
        JsonNode cases = JSON.readTree(new File(args[0]));
        ObjectNode vectors = JSON.createObjectNode();
        for (JsonNode c : cases.get("cases")) {
            vectors.set(c.get("name").asText(), render(c));
        }
        JSON.writeValue(new File(args[1]), vectors);

        ObjectNode locales = JSON.createObjectNode();
        locales.put("jvm.default", Locale.getDefault().toLanguageTag());
        locales.put("jvm.timezone", java.util.TimeZone.getDefault().getID());
        for (Iterator<JsonNode> it = cases.get("locales").elements(); it.hasNext(); ) {
            String tag = it.next().asText();
            locales.set(tag, locale(tag));
        }
        JSON.writeValue(new File(args[2]), locales);
    }
}

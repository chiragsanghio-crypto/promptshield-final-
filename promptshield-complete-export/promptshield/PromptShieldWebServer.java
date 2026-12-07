import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.awt.Desktop;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.Executors;

/**
 * Full Java 11 HTTP Server & Security Firewall Backend for PromptShield.
 * Powers all /api/* endpoints, /v1/chat/completions proxy, /benchmark/run,
 * the Product Website (/), and the Command Center (/app).
 */
public class PromptShieldWebServer {
    private static Path rootDir;
    private static PromptShieldEngine engine;

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getProperty("port", "8000"));
        boolean openBrowser = Boolean.parseBoolean(System.getProperty("open", "true"));
        rootDir = Paths.get("").toAbsolutePath().normalize();
        engine = new PromptShieldEngine(rootDir);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", PromptShieldWebServer::handleRequest);
        server.setExecutor(Executors.newFixedThreadPool(12));
        server.start();

        String url = "http://127.0.0.1:" + port + "/";
        System.out.println("PromptShield Backend & Website running at " + url);
        System.out.println("Command Center URL: http://127.0.0.1:" + port + "/app");

        if (openBrowser && Desktop.isDesktopSupported()) {
            try {
                Desktop.getDesktop().browse(new URI(url));
            } catch (Exception ignored) {
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void handleRequest(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod().toUpperCase(Locale.ROOT);
        String path = ex.getRequestURI().getPath();

        if ("OPTIONS".equals(method)) {
            ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
            ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
            ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
            ex.sendResponseHeaders(204, -1);
            return;
        }

        try {
            if ("GET".equals(method)) {
                if ("/api/health".equals(path)) {
                    Map<String, Object> h = new LinkedHashMap<>();
                    h.put("status", "ok");
                    h.put("service", "PromptShield");
                    h.put("backend", "java11-firewall");
                    h.put("version", "0.9.0");
                    sendJson(ex, 200, h);
                    return;
                }
                if ("/api/stats".equals(path)) {
                    sendJson(ex, 200, engine.getStats());
                    return;
                }
                if ("/api/analytics".equals(path)) {
                    sendJson(ex, 200, engine.getAnalytics());
                    return;
                }
                if ("/api/keys".equals(path)) {
                    sendJson(ex, 200, engine.listApiKeys());
                    return;
                }
                if ("/api/upstream/detect".equals(path)) {
                    sendJson(ex, 200, engine.detectLocalModels());
                    return;
                }
                if ("/api/logs".equals(path)) {
                    sendJson(ex, 200, engine.getLogs());
                    return;
                }
                if ("/api/policy".equals(path)) {
                    sendJson(ex, 200, engine.getPolicy());
                    return;
                }
                if ("/api/benchmark/latest".equals(path)) {
                    sendJson(ex, 200, engine.getLastBenchmark());
                    return;
                }
            }

            if ("POST".equals(method)) {
                Map<String, Object> body = readJsonBody(ex);
                if ("/api/firewall/scan".equals(path)) {
                    List<Map<String, String>> msgs = extractMessages(body);
                    String sid = strOrNull(body.get("session_id"));
                    String ctx = strOrNull(body.get("untrusted_context"));
                    String model = strOrNull(body.get("model"));
                    boolean scanOnly = Boolean.TRUE.equals(body.get("scan_only"));
                    sendJson(ex, 200, engine.processChat(msgs, sid, ctx, model, scanOnly, true, false));
                    return;
                }
                if ("/api/firewall/compare".equals(path)) {
                    sendJson(ex, 200, engine.compareAB(
                        strOrEmpty(body.get("prompt")),
                        strOrNull(body.get("untrusted_context")),
                        strOrNull(body.get("session_id"))
                    ));
                    return;
                }
                if ("/api/firewall/inspect-output".equals(path)) {
                    sendJson(ex, 200, engine.inspectOutput(
                        strOrEmpty(body.get("response_text")),
                        strOrNull(body.get("canary_token"))
                    ));
                    return;
                }
                if ("/api/redteam/mutate".equals(path)) {
                    sendJson(ex, 200, engine.mutateAndTest(strOrEmpty(body.get("prompt"))));
                    return;
                }
                if ("/v1/chat/completions".equals(path)) {
                    sendJson(ex, 200, engine.openaiChatCompletions(body));
                    return;
                }
                if ("/api/benchmark/run".equals(path)) {
                    sendJson(ex, 200, engine.runBenchmark());
                    return;
                }
                if ("/api/policy".equals(path)) {
                    sendJson(ex, 200, engine.updatePolicy(body));
                    return;
                }
                if ("/api/session/reset".equals(path)) {
                    engine.resetSessions(strOrNull(body.get("session_id")));
                    Map<String, Object> res = new LinkedHashMap<>();
                    res.put("status", "reset");
                    sendJson(ex, 200, res);
                    return;
                }
                if ("/api/keys".equals(path)) {
                    sendJson(ex, 200, engine.createApiKey(strOrEmpty(body.get("name")), strOrEmpty(body.get("scope"))));
                    return;
                }
                if ("/api/upstream".equals(path)) {
                    sendJson(ex, 200, engine.configureUpstream(
                        strOrEmpty(body.get("upstream_url")),
                        strOrEmpty(body.get("api_key")),
                        strOrEmpty(body.get("model"))
                    ));
                    return;
                }
                if ("/api/upstream/test".equals(path)) {
                    sendJson(ex, 200, engine.testUpstream());
                    return;
                }
            }

            // Static & HTML pages
            if ("/docs".equals(path)) {
                String docsHtml =
                    "<!doctype html><html><head><meta charset='utf-8'><title>PromptShield API Reference</title>"
                    + "<style>body{font-family:system-ui,sans-serif;background:#070b14;color:#e6edf7;max-width:860px;margin:40px auto;padding:0 20px;line-height:1.6;}"
                    + "code,pre{background:#0f1726;padding:3px 7px;border-radius:6px;color:#38bdf8;}pre{padding:14px;overflow:auto;}</style></head><body>"
                    + "<h1>PromptShield Live Backend API Reference</h1>"
                    + "<p>Active Engine: <code>Java 11 Security Firewall Backend (v0.9.0)</code> (FastAPI Swagger also available when running <code>python run_ui.py</code>).</p>"
                    + "<h3>Live Endpoints</h3><ul>"
                    + "<li><code>GET /api/health</code> &mdash; Backend health &amp; active engine info</li>"
                    + "<li><code>POST /v1/chat/completions</code> &mdash; OpenAI-compatible firewall proxy</li>"
                    + "<li><code>POST /api/firewall/scan</code> &mdash; Inbound/full scan verdict &amp; findings</li>"
                    + "<li><code>POST /api/firewall/compare</code> &mdash; A/B Unprotected vs. PromptShield comparison</li>"
                    + "<li><code>POST /api/firewall/inspect-output</code> &mdash; Layer 4 Output Guard check</li>"
                    + "<li><code>POST /api/redteam/mutate</code> &mdash; Generate &amp; test 6 evasion mutations live</li>"
                    + "<li><code>POST /api/benchmark/run</code> &mdash; Run 72-case A/B red-team benchmark</li>"
                    + "<li><code>GET /api/stats</code>, <code>GET /api/logs</code>, <code>GET|POST /api/policy</code></li>"
                    + "</ul><p><a style='color:#38bdf8' href='/'>&larr; Back to Website</a> | <a style='color:#38bdf8' href='/app'>Open Command Center &rarr;</a></p></body></html>";
                sendBytes(ex, 200, "text/html; charset=utf-8", docsHtml.getBytes(StandardCharsets.UTF_8));
                return;
            }

            Path target;
            if ("/".equals(path)) {
                target = rootDir.resolve("promptshield/static/website.html");
            } else if ("/app".equals(path) || "/dashboard".equals(path)) {
                target = rootDir.resolve("promptshield/static/index.html");
            } else if ("/benchmark/dataset.json".equals(path)) {
                target = rootDir.resolve("benchmark/dataset.json");
            } else if (path.startsWith("/static/")) {
                String rel = path.substring("/static/".length());
                Path staticRoot = rootDir.resolve("promptshield/static").normalize();
                target = staticRoot.resolve(rel).normalize();
                if (!target.startsWith(staticRoot)) {
                    send404(ex);
                    return;
                }
            } else {
                send404(ex);
                return;
            }

            if (!Files.isRegularFile(target)) {
                send404(ex);
                return;
            }
            sendBytes(ex, 200, mimeType(target.toString()), Files.readAllBytes(target));
        } catch (Exception err) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("error", err.getClass().getSimpleName());
            e.put("message", err.getMessage() == null ? "Internal error" : err.getMessage());
            sendJson(ex, 500, e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> readJsonBody(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody()) {
            String raw = new String(is.readAllBytes(), StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) return new LinkedHashMap<>();
            Object parsed = PromptShieldEngine.parseJson(raw);
            if (parsed instanceof Map) return (Map<String, Object>) parsed;
            return new LinkedHashMap<>();
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, String>> extractMessages(Map<String, Object> body) {
        List<Map<String, String>> list = new ArrayList<>();
        Object raw = body.get("messages");
        if (raw instanceof List) {
            for (Object it : (List<Object>) raw) {
                if (it instanceof Map) {
                    Map<String, Object> m = (Map<String, Object>) it;
                    Map<String, String> clean = new LinkedHashMap<>();
                    clean.put("role", String.valueOf(m.getOrDefault("role", "user")));
                    clean.put("content", String.valueOf(m.getOrDefault("content", "")));
                    list.add(clean);
                }
            }
        }
        if (list.isEmpty() && body.containsKey("prompt")) {
            Map<String, String> u = new LinkedHashMap<>();
            u.put("role", "user");
            u.put("content", strOrEmpty(body.get("prompt")));
            list.add(u);
        }
        return list;
    }

    private static String strOrNull(Object o) { return o == null ? null : String.valueOf(o); }
    private static String strOrEmpty(Object o) { return o == null ? "" : String.valueOf(o); }

    private static void sendJson(HttpExchange ex, int status, Object data) throws IOException {
        byte[] bytes = PromptShieldEngine.toJson(data).getBytes(StandardCharsets.UTF_8);
        sendBytes(ex, status, "application/json; charset=utf-8", bytes);
    }

    private static void sendBytes(HttpExchange ex, int status, String contentType, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(status, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }

    private static void send404(HttpExchange ex) throws IOException {
        sendBytes(ex, 404, "text/plain; charset=utf-8", "Not Found".getBytes(StandardCharsets.UTF_8));
    }

    private static String mimeType(String name) {
        if (name.endsWith(".html")) return "text/html; charset=utf-8";
        if (name.endsWith(".css")) return "text/css; charset=utf-8";
        if (name.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (name.endsWith(".json")) return "application/json; charset=utf-8";
        return "application/octet-stream";
    }
}

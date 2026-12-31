import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/** 把 maven.neoforged.net 的请求转到 ForgeCDN，给无法直连的构建环境用。 */
public final class NeoForgeMirror {
    private NeoForgeMirror() {}

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        String upstream = args[1];
        char[] password = "changeit".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of("/tmp/neoforged-mirror.p12"))) {
            keys.load(in, password);
        }
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keys, password);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(keyManagers.getKeyManagers(), null, null);

        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(20))
                .build();
        server.createContext("/", exchange -> {
            try {
                URI incoming = exchange.getRequestURI();
                String path = incoming.getRawPath();
                if (incoming.getRawQuery() != null) {
                    path += "?" + incoming.getRawQuery();
                }
                HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(upstream + path));
                String method = exchange.getRequestMethod();
                String userAgent = exchange.getRequestHeaders().getFirst("User-Agent");
                if (userAgent != null) {
                    request.header("User-Agent", userAgent);
                }
                request.method(method, HttpRequest.BodyPublishers.noBody());
                HttpResponse<byte[]> response = client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
                exchange.getResponseHeaders().set(
                        "Content-Type",
                        response.headers().firstValue("Content-Type").orElse("application/octet-stream"));
                byte[] body = response.body();
                exchange.sendResponseHeaders(response.statusCode(), method.equals("HEAD") ? -1 : body.length);
                if (!method.equals("HEAD")) {
                    exchange.getResponseBody().write(body);
                }
            } catch (Exception error) {
                System.err.println("mirror error: " + error);
                try {
                    exchange.sendResponseHeaders(502, -1);
                } catch (IOException ignored) {
                }
            } finally {
                exchange.close();
            }
        });
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("mirror listening on " + port);
    }
}

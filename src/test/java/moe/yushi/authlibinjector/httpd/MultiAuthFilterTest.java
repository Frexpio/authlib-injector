/*
 * Copyright (C) 2026  Haowei Wen <yushijinhun@gmail.com> and contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package moe.yushi.authlibinjector.httpd;

import static java.util.Collections.emptyList;
import static java.util.Collections.emptyMap;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import moe.yushi.authlibinjector.internal.fi.iki.elonen.IHTTPSession;
import moe.yushi.authlibinjector.internal.fi.iki.elonen.Response;

public class MultiAuthFilterTest {

	private static final String DOMAIN = "sessionserver.mojang.com";

	@Test
	public void testRegistersJoinWithEveryProvider(@TempDir java.nio.file.Path tempDir) throws Exception {
		HttpServer server = startServer();
		AtomicInteger firstJoins = new AtomicInteger();
		AtomicInteger secondJoins = new AtomicInteger();
		AtomicReference<String> receivedBody = new AtomicReference<>();
		server.createContext("/first/sessionserver/session/minecraft/join", exchange -> {
			firstJoins.incrementAndGet();
			receivedBody.set(readBody(exchange.getRequestBody()));
			exchange.sendResponseHeaders(204, -1);
			exchange.close();
		});
		server.createContext("/second/sessionserver/session/minecraft/join", exchange -> {
			secondJoins.incrementAndGet();
			exchange.sendResponseHeaders(204, -1);
			exchange.close();
		});
		try {
			MultiAuthFilter filter = new MultiAuthFilter(loadConfig(tempDir, server.getAddress().getPort(),
					"\"stopFallbackIfProfileExists\":false", "deny"));
			String body = "{\"accessToken\":\"secret\",\"selectedProfile\":\"uuid\",\"serverId\":\"abc\"}";
			Optional<Response> optional = filter.handle(processor(), DOMAIN, "/session/minecraft/join", new PostSession(body));
			assertTrue(optional.isPresent());
			try (Response response = optional.get()) {
				assertEquals(204, response.getStatus().getRequestStatus());
				assertEquals(body, receivedBody.get());
			}
			assertEquals(1, firstJoins.get());
			assertEquals(1, secondJoins.get());
		} finally {
			server.stop(0);
		}
	}

	@Test
	public void testFallbackReturnsFullTextureProfile(@TempDir java.nio.file.Path tempDir) throws Exception {
		HttpServer server = startServer();
		AtomicInteger profileLookups = new AtomicInteger();
		AtomicInteger secondProviderCalls = new AtomicInteger();
		String profileResponse = "{\"id\":\"uuid\",\"name\":\"Player\",\"properties\":[{\"name\":\"textures\",\"value\":\"payload\",\"signature\":\"signature\"}]}";
		server.createContext("/first/sessionserver/session/minecraft/hasJoined", exchange -> {
			exchange.sendResponseHeaders(204, -1);
			exchange.close();
		});
		server.createContext("/first/api/profiles/minecraft", exchange -> {
			profileLookups.incrementAndGet();
			byte[] response = "[]".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, response.length);
			exchange.getResponseBody().write(response);
			exchange.close();
		});
		server.createContext("/second/sessionserver/session/minecraft/hasJoined", exchange -> {
			secondProviderCalls.incrementAndGet();
			byte[] response = profileResponse.getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, response.length);
			exchange.getResponseBody().write(response);
			exchange.close();
		});
		try {
			MultiAuthFilter filter = new MultiAuthFilter(loadConfig(tempDir, server.getAddress().getPort(),
					"\"stopFallbackIfProfileExists\":true", "deny"));
			Optional<Response> optional = filter.handle(processor(), DOMAIN,
					"/session/minecraft/hasJoined?username=Player&serverId=abc", new GetSession());
			assertTrue(optional.isPresent());
			try (Response response = optional.get()) {
				assertEquals(200, response.getStatus().getRequestStatus());
				assertEquals(profileResponse, readBody(response.getData()));
			}
			assertEquals(1, profileLookups.get());
			assertEquals(1, secondProviderCalls.get());
		} finally {
			server.stop(0);
		}
	}

	@Test
	public void testStopsWhenRejectedUsernameExists(@TempDir java.nio.file.Path tempDir) throws Exception {
		HttpServer server = startServer();
		AtomicInteger secondProviderCalls = new AtomicInteger();
		server.createContext("/first/sessionserver/session/minecraft/hasJoined", exchange -> {
			exchange.sendResponseHeaders(204, -1);
			exchange.close();
		});
		server.createContext("/first/api/profiles/minecraft", exchange -> {
			byte[] response = "[{\"id\":\"uuid\",\"name\":\"Player\"}]".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, response.length);
			exchange.getResponseBody().write(response);
			exchange.close();
		});
		server.createContext("/second/sessionserver/session/minecraft/hasJoined", exchange -> {
			secondProviderCalls.incrementAndGet();
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});
		try {
			MultiAuthFilter filter = new MultiAuthFilter(loadConfig(tempDir, server.getAddress().getPort(),
					"\"stopFallbackIfProfileExists\":true", "deny"));
			Optional<Response> optional = filter.handle(processor(), DOMAIN,
					"/session/minecraft/hasJoined?username=Player&serverId=abc", new GetSession());
			assertTrue(optional.isPresent());
			try (Response response = optional.get()) {
				assertEquals(204, response.getStatus().getRequestStatus());
			}
			assertEquals(0, secondProviderCalls.get());
		} finally {
			server.stop(0);
		}
	}

	@Test
	public void testDeniesWhenProviderIsUnavailableByDefault(@TempDir java.nio.file.Path tempDir) throws Exception {
		HttpServer server = startServer();
		AtomicInteger secondProviderCalls = new AtomicInteger();
		server.createContext("/first/sessionserver/session/minecraft/join", exchange -> {
			exchange.sendResponseHeaders(503, -1);
			exchange.close();
		});
		server.createContext("/second/sessionserver/session/minecraft/join", exchange -> {
			secondProviderCalls.incrementAndGet();
			exchange.sendResponseHeaders(204, -1);
			exchange.close();
		});
		try {
			MultiAuthFilter filter = new MultiAuthFilter(loadConfig(tempDir, server.getAddress().getPort(),
					"\"stopFallbackIfProfileExists\":false", "deny"));
			Optional<Response> optional = filter.handle(processor(), DOMAIN, "/session/minecraft/join",
					new PostSession("{}"));
			assertTrue(optional.isPresent());
			try (Response response = optional.get()) {
				assertEquals(502, response.getStatus().getRequestStatus());
			}
			assertEquals(0, secondProviderCalls.get());
		} finally {
			server.stop(0);
		}
	}

	private static MultiAuthConfig loadConfig(java.nio.file.Path tempDir, int port, String secondProviderOptions,
			String unavailablePolicy) throws IOException {
		String root = "http://127.0.0.1:" + port + "/";
		String config = "{\"version\":1,\"timeoutSeconds\":3,\"onProviderUnavailable\":\"" + unavailablePolicy
				+ "\",\"providers\":[{\"id\":\"first\",\"type\":\"yggdrasil\",\"apiRoot\":\"" + root
				+ "first/\",\"stopFallbackIfProfileExists\":true},{\"id\":\"second\",\"type\":\"yggdrasil\",\"apiRoot\":\""
				+ root + "second/\"," + secondProviderOptions + "}]}";
		java.nio.file.Path configPath = tempDir.resolve("multiAuth.json");
		Files.write(configPath, config.getBytes(StandardCharsets.UTF_8));
		return MultiAuthConfig.loadOrCreate(configPath);
	}

	private static HttpServer startServer() throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.start();
		return server;
	}

	private static URLProcessor processor() {
		return new URLProcessor(emptyList(), (domain, path) -> Optional.empty());
	}

	private static String readBody(InputStream in) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] buffer = new byte[1024];
		int length;
		while ((length = in.read(buffer)) != -1) {
			out.write(buffer, 0, length);
		}
		return new String(out.toByteArray(), StandardCharsets.UTF_8);
	}

	private static class PostSession implements IHTTPSession {
		private final byte[] body;

		PostSession(String body) {
			this.body = body.getBytes(StandardCharsets.UTF_8);
		}

		@Override
		public InetSocketAddress getRemoteAddress() {
			return new InetSocketAddress("127.0.0.1", 0);
		}

		@Override
		public String getMethod() {
			return "POST";
		}

		@Override
		public String getUri() {
			return "/join";
		}

		@Override
		public String getQueryParameterString() {
			return null;
		}

		@Override
		public Map<String, List<String>> getParameters() {
			return emptyMap();
		}

		@Override
		public Map<String, String> getHeaders() {
			return emptyMap();
		}

		@Override
		public InputStream getInputStream() {
			return new ByteArrayInputStream(body);
		}
	}

	private static class GetSession implements IHTTPSession {

		@Override
		public InetSocketAddress getRemoteAddress() {
			return new InetSocketAddress("127.0.0.1", 0);
		}

		@Override
		public String getMethod() {
			return "GET";
		}

		@Override
		public String getUri() {
			return "/hasJoined";
		}

		@Override
		public String getQueryParameterString() {
			return "username=Player&serverId=abc";
		}

		@Override
		public Map<String, List<String>> getParameters() {
			return Collections.singletonMap("username", Arrays.asList("Player"));
		}

		@Override
		public Map<String, String> getHeaders() {
			return emptyMap();
		}

		@Override
		public InputStream getInputStream() {
			return null;
		}
	}
}

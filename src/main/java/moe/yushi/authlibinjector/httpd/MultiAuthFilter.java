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

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Optional.empty;
import static moe.yushi.authlibinjector.util.IOUtils.asBytes;
import static moe.yushi.authlibinjector.util.IOUtils.asString;
import static moe.yushi.authlibinjector.util.IOUtils.CONTENT_TYPE_JSON;
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonArray;
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonObject;
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonString;
import static moe.yushi.authlibinjector.util.JsonUtils.parseJson;
import static moe.yushi.authlibinjector.util.Logging.log;
import static moe.yushi.authlibinjector.util.Logging.Level.INFO;
import static moe.yushi.authlibinjector.util.Logging.Level.WARNING;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import moe.yushi.authlibinjector.Config;
import moe.yushi.authlibinjector.internal.fi.iki.elonen.IHTTPSession;
import moe.yushi.authlibinjector.internal.fi.iki.elonen.Response;
import moe.yushi.authlibinjector.internal.fi.iki.elonen.Status;
import moe.yushi.authlibinjector.internal.org.json.simple.JSONArray;
import moe.yushi.authlibinjector.internal.org.json.simple.JSONObject;

public class MultiAuthFilter implements URLFilter {

	private static final String DOMAIN = "sessionserver.mojang.com";
	private static final String JOIN_PATH = "/session/minecraft/join";
	private static final String HAS_JOINED_PATH = "/session/minecraft/hasJoined";
	private static final String MOJANG_HAS_JOINED = "https://sessionserver.mojang.com" + HAS_JOINED_PATH;
	private static final String MOJANG_PROFILE_LOOKUP = "https://api.mojang.com/profiles/minecraft";

	private static final List<String> IGNORED_HEADERS = Arrays.asList(
			"host", "expect", "connection", "keep-alive", "transfer-encoding");

	private final MultiAuthConfig config;

	public MultiAuthFilter(MultiAuthConfig config) {
		this.config = config;
		for (MultiAuthConfig.Provider provider : config.getProviders()) {
			if (provider.getType() == MultiAuthConfig.ProviderType.YGGDRASIL
					&& provider.getApiRoot().startsWith("http://")) {
				log(WARNING, "Provider [" + provider.getId()
						+ "] uses HTTP; MultiAuth will send session access tokens without transport encryption");
			}
		}
	}

	@Override
	public boolean canHandle(String domain) {
		return DOMAIN.equals(domain);
	}

	@Override
	public boolean canHandle(String domain, String path) {
		String pathname = path;
		int queryStart = pathname.indexOf('?');
		if (queryStart != -1) {
			pathname = pathname.substring(0, queryStart);
		}
		return canHandle(domain) && (JOIN_PATH.equals(pathname) || HAS_JOINED_PATH.equals(pathname));
	}

	@Override
	public Optional<Response> handle(URLProcessor urlProcessor, String domain, String path, IHTTPSession session) throws IOException {
		if (!canHandle(domain, path)) {
			return empty();
		}

		String pathname = path;
		int queryStart = pathname.indexOf('?');
		if (queryStart != -1) {
			pathname = pathname.substring(0, queryStart);
		}

		if (JOIN_PATH.equals(pathname) && "POST".equals(session.getMethod())) {
			return Optional.of(handleJoin(urlProcessor, session));
		}
		if (HAS_JOINED_PATH.equals(pathname) && "GET".equals(session.getMethod())) {
			return Optional.of(handleHasJoined(urlProcessor, session, path));
		}
		return empty();
	}

	private Response handleJoin(URLProcessor urlProcessor, IHTTPSession session) throws IOException {
		InputStream requestBody = session.getInputStream();
		byte[] body = requestBody == null ? new byte[0] : asBytes(requestBody);
		HttpURLConnection lastRejection = null;
		HttpURLConnection firstSuccess = null;

		for (MultiAuthConfig.Provider provider : config.getProviders()) {
			HttpURLConnection connection = null;
			try {
				connection = openProviderRequest(session, provider, JOIN_PATH, body);
				int status = connection.getResponseCode();
				if (status == Status.NO_CONTENT.getRequestStatus()) {
					log(INFO, "Registered session with authentication provider [" + provider.getId() + "]");
					if (firstSuccess == null) {
						firstSuccess = connection;
					} else {
						connection.disconnect();
					}
					continue;
				}
				if (isAuthenticationRejection(status)) {
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					lastRejection = connection;
					continue;
				}

				connection.disconnect();
				if (!handleUnavailable(provider, status)) {
					if (firstSuccess != null) {
						firstSuccess.disconnect();
					}
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					return unavailableResponse();
				}
			} catch (IOException e) {
				if (connection != null) {
					connection.disconnect();
				}
				if (!handleUnavailable(provider, e)) {
					if (firstSuccess != null) {
						firstSuccess.disconnect();
					}
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					return unavailableResponse();
				}
			}
		}

		if (firstSuccess != null) {
			if (lastRejection != null) {
				lastRejection.disconnect();
			}
			return urlProcessor.responseFromConnection(firstSuccess);
		}
		if (lastRejection != null) {
			return urlProcessor.responseFromConnection(lastRejection);
		}
		return unavailableResponse();
	}

	private Response handleHasJoined(URLProcessor urlProcessor, IHTTPSession session, String path) throws IOException {
		String username = getUsername(session);
		if (username == null || username.isEmpty()) {
			return Response.newFixedLength(Status.BAD_REQUEST, null, "Missing username");
		}

		HttpURLConnection lastRejection = null;
		for (MultiAuthConfig.Provider provider : config.getProviders()) {
			HttpURLConnection connection = null;
			try {
				connection = openProviderRequest(session, provider, path, null);
				int status = connection.getResponseCode();
				if (status >= 200 && status < 300 && status != Status.NO_CONTENT.getRequestStatus()) {
					log(INFO, "Authenticated session with provider [" + provider.getId() + "]");
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					return urlProcessor.responseFromConnection(connection);
				}

				if (isAuthenticationRejection(status)) {
					if (provider.shouldStopFallbackIfProfileExists()) {
						try {
							if (profileExists(provider, username)) {
								log(WARNING, "Provider [" + provider.getId() + "] has a profile for [" + username
										+ "] but rejected its session; stopping authentication fallback");
								if (lastRejection != null) {
									lastRejection.disconnect();
								}
								return urlProcessor.responseFromConnection(connection);
							}
						} catch (IOException e) {
							connection.disconnect();
							if (lastRejection != null) {
								lastRejection.disconnect();
							}
							if (!handleUnavailable(provider, e)) {
								return unavailableResponse();
							}
							continue;
						}
					}

					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					lastRejection = connection;
					continue;
				}

				connection.disconnect();
				if (!handleUnavailable(provider, status)) {
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					return unavailableResponse();
				}
			} catch (IOException e) {
				if (connection != null) {
					connection.disconnect();
				}
				if (!handleUnavailable(provider, e)) {
					if (lastRejection != null) {
						lastRejection.disconnect();
					}
					return unavailableResponse();
				}
			}
		}

		if (lastRejection != null) {
			return urlProcessor.responseFromConnection(lastRejection);
		}
		return unavailableResponse();
	}

	private HttpURLConnection openProviderRequest(IHTTPSession session, MultiAuthConfig.Provider provider,
			String path, byte[] body) throws IOException {
		String url = provider.getType() == MultiAuthConfig.ProviderType.MOJANG
				? (JOIN_PATH.equals(path) ? "https://sessionserver.mojang.com" + JOIN_PATH : MOJANG_HAS_JOINED)
				: provider.getApiRoot() + "sessionserver" + path;
		if (session.getQueryParameterString() != null && !JOIN_PATH.equals(path)) {
			url += "?" + session.getQueryParameterString();
		}

		Proxy proxy = getProxy(provider);
		HttpURLConnection connection = (HttpURLConnection) (proxy == null
				? new URL(url).openConnection()
				: new URL(url).openConnection(proxy));
		connection.setInstanceFollowRedirects(false);
		connection.setConnectTimeout(config.getTimeoutMillis());
		connection.setReadTimeout(config.getTimeoutMillis());
		connection.setRequestMethod(session.getMethod());
		Map<String, String> headers = new LinkedHashMap<>(session.getHeaders());
		IGNORED_HEADERS.forEach(headers::remove);
		headers.forEach(connection::setRequestProperty);

		if (body != null) {
			connection.setDoOutput(true);
			try (OutputStream out = connection.getOutputStream()) {
				out.write(body);
			}
		}
		return connection;
	}

	private boolean profileExists(MultiAuthConfig.Provider provider, String username) throws IOException {
		String endpoint = provider.getType() == MultiAuthConfig.ProviderType.MOJANG
				? MOJANG_PROFILE_LOOKUP
				: provider.getApiRoot() + "api/profiles/minecraft";
		Proxy proxy = getProxy(provider);
		HttpURLConnection connection = (HttpURLConnection) (proxy == null
				? new URL(endpoint).openConnection()
				: new URL(endpoint).openConnection(proxy));
		connection.setInstanceFollowRedirects(false);
		connection.setConnectTimeout(config.getTimeoutMillis());
		connection.setReadTimeout(config.getTimeoutMillis());
		connection.setRequestMethod("POST");
		connection.setDoOutput(true);
		connection.setRequestProperty("Content-Type", CONTENT_TYPE_JSON);
		byte[] request = JSONArray.toJSONString(Collections.singletonList(username)).getBytes(UTF_8);
		try (OutputStream out = connection.getOutputStream()) {
			out.write(request);
		}

		int status = connection.getResponseCode();
		if (status != Status.OK.getRequestStatus()) {
			connection.disconnect();
			throw new IOException("Profile lookup returned HTTP " + status);
		}

		try (java.io.InputStream in = connection.getInputStream()) {
			JSONArray profiles = asJsonArray(parseJson(asString(asBytes(in))));
			for (Object item : profiles) {
				JSONObject profile = asJsonObject(item);
				if (username.equalsIgnoreCase(asJsonString(profile.get("name")))) {
					return true;
				}
			}
			return false;
		} catch (RuntimeException e) {
			throw new IOException("Invalid profile lookup response", e);
		} finally {
			connection.disconnect();
		}
	}

	private static String getUsername(IHTTPSession session) {
		List<String> values = session.getParameters().get("username");
		return values == null || values.isEmpty() ? null : values.get(0);
	}

	private static boolean isAuthenticationRejection(int status) {
		return status == Status.NO_CONTENT.getRequestStatus()
				|| (status >= 400 && status < 500 && status != 408 && status != 429);
	}

	private boolean handleUnavailable(MultiAuthConfig.Provider provider, int status) {
		log(WARNING, "Authentication provider [" + provider.getId() + "] returned HTTP " + status);
		return config.shouldContinueOnProviderUnavailable();
	}

	private boolean handleUnavailable(MultiAuthConfig.Provider provider, IOException error) {
		log(WARNING, "Authentication provider [" + provider.getId() + "] is unavailable", error);
		return config.shouldContinueOnProviderUnavailable();
	}

	private static Response unavailableResponse() {
		return Response.newFixedLength(Status.BAD_GATEWAY, null, "Authentication provider unavailable");
	}

	private static Proxy getProxy(MultiAuthConfig.Provider provider) {
		return provider.getType() == MultiAuthConfig.ProviderType.MOJANG ? Config.mojangProxy : null;
	}
}

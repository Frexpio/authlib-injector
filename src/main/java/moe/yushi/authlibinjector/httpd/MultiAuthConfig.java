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
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonArray;
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonObject;
import static moe.yushi.authlibinjector.util.JsonUtils.asJsonString;
import static moe.yushi.authlibinjector.util.JsonUtils.parseJson;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import moe.yushi.authlibinjector.internal.org.json.simple.JSONArray;
import moe.yushi.authlibinjector.internal.org.json.simple.JSONObject;

public final class MultiAuthConfig {

	private static final int DEFAULT_TIMEOUT_SECONDS = 5;
	private static final int MAX_TIMEOUT_SECONDS = 120;

	public enum ProviderType {
		MOJANG, YGGDRASIL
	}

	public static final class Provider {
		private final String id;
		private final ProviderType type;
		private final String apiRoot;
		private final boolean stopFallbackIfProfileExists;

		private Provider(String id, ProviderType type, String apiRoot, boolean stopFallbackIfProfileExists) {
			this.id = id;
			this.type = type;
			this.apiRoot = apiRoot;
			this.stopFallbackIfProfileExists = stopFallbackIfProfileExists;
		}

		public String getId() {
			return id;
		}

		public ProviderType getType() {
			return type;
		}

		public String getApiRoot() {
			return apiRoot;
		}

		public boolean shouldStopFallbackIfProfileExists() {
			return stopFallbackIfProfileExists;
		}
	}

	private final List<Provider> providers;
	private final int timeoutMillis;
	private final boolean continueOnProviderUnavailable;

	private MultiAuthConfig(List<Provider> providers, int timeoutMillis, boolean continueOnProviderUnavailable) {
		this.providers = Collections.unmodifiableList(providers);
		this.timeoutMillis = timeoutMillis;
		this.continueOnProviderUnavailable = continueOnProviderUnavailable;
	}

	public static MultiAuthConfig loadOrCreate(Path path) throws IOException {
		if (!Files.exists(path)) {
			try {
				writeDefaultConfig(path);
			} catch (FileAlreadyExistsException ignored) {
				// Another injector instance created the file first.
			}
		}
		return parse(new String(Files.readAllBytes(path), UTF_8));
	}

	private static void writeDefaultConfig(Path path) throws IOException {
		String defaultConfig = "{\n"
				+ "  \"version\": 1,\n"
				+ "  \"timeoutSeconds\": " + DEFAULT_TIMEOUT_SECONDS + ",\n"
				+ "  \"onProviderUnavailable\": \"deny\",\n"
				+ "  \"providers\": [\n"
				+ "    {\n"
				+ "      \"id\": \"mojang\",\n"
				+ "      \"type\": \"mojang\",\n"
				+ "      \"stopFallbackIfProfileExists\": true\n"
				+ "    },\n"
				+ "    {\n"
				+ "      \"id\": \"custom\",\n"
				+ "      \"type\": \"yggdrasil\",\n"
				+ "      \"apiRoot\": \"https://auth.example/\",\n"
				+ "      \"stopFallbackIfProfileExists\": false\n"
				+ "    }\n"
				+ "  ]\n"
				+ "}\n";
		Files.write(path, defaultConfig.getBytes(UTF_8), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
	}

	private static MultiAuthConfig parse(String jsonText) {
		JSONObject root = asJsonObject(parseJson(jsonText));
		if (!(root.get("version") instanceof Number) || ((Number) root.get("version")).doubleValue() != 1) {
			throw new IllegalArgumentException("Unsupported multiAuth.json version");
		}

		int timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
		if (root.containsKey("timeoutSeconds")) {
			Object timeout = root.get("timeoutSeconds");
			if (!(timeout instanceof Number)) {
				throw new IllegalArgumentException("multiAuth.json timeoutSeconds must be a number");
			}
			double timeoutValue = ((Number) timeout).doubleValue();
			if (timeoutValue != Math.floor(timeoutValue)) {
				throw new IllegalArgumentException("multiAuth.json timeoutSeconds must be an integer");
			}
			timeoutSeconds = (int) timeoutValue;
		}
		if (timeoutSeconds < 1 || timeoutSeconds > MAX_TIMEOUT_SECONDS) {
			throw new IllegalArgumentException("multiAuth.json timeoutSeconds must be between 1 and " + MAX_TIMEOUT_SECONDS);
		}

		boolean continueOnUnavailable = false;
		if (root.containsKey("onProviderUnavailable")) {
			String policy = asJsonString(root.get("onProviderUnavailable"));
			if ("continue".equals(policy)) {
				continueOnUnavailable = true;
			} else if (!"deny".equals(policy)) {
				throw new IllegalArgumentException("multiAuth.json onProviderUnavailable must be 'deny' or 'continue'");
			}
		}

		List<Provider> providers = new ArrayList<>();
		Set<String> ids = new HashSet<>();
		for (Object item : asJsonArray(root.get("providers"))) {
			JSONObject rawProvider = asJsonObject(item);
			String id = asJsonString(rawProvider.get("id"));
			if (id.trim().isEmpty() || !ids.add(id)) {
				throw new IllegalArgumentException("multiAuth.json provider ids must be non-empty and unique");
			}

			ProviderType type;
			String rawType = asJsonString(rawProvider.get("type"));
			if ("mojang".equals(rawType)) {
				type = ProviderType.MOJANG;
			} else if ("yggdrasil".equals(rawType)) {
				type = ProviderType.YGGDRASIL;
			} else {
				throw new IllegalArgumentException("Unsupported provider type for '" + id + "': " + rawType);
			}

			String apiRoot = null;
			if (type == ProviderType.YGGDRASIL) {
				apiRoot = asJsonString(rawProvider.get("apiRoot"));
				if (!apiRoot.regionMatches(true, 0, "http://", 0, 7)
						&& !apiRoot.regionMatches(true, 0, "https://", 0, 8)) {
					apiRoot = "https://" + apiRoot;
				}
				try {
					URL parsedApiRoot = new URL(apiRoot);
					if (!("http".equals(parsedApiRoot.getProtocol()) || "https".equals(parsedApiRoot.getProtocol()))
							|| parsedApiRoot.getHost().isEmpty()
							|| parsedApiRoot.getUserInfo() != null
							|| parsedApiRoot.getQuery() != null
							|| parsedApiRoot.getRef() != null) {
						throw new IllegalArgumentException("Provider '" + id + "' apiRoot must be an HTTP(S) URL");
					}
				} catch (MalformedURLException e) {
					throw new IllegalArgumentException("Provider '" + id + "' apiRoot must be an HTTP(S) URL");
				}
				if (!apiRoot.endsWith("/")) {
					apiRoot += "/";
				}
			}

			Object stopFallback = rawProvider.get("stopFallbackIfProfileExists");
			if (stopFallback != null && !(stopFallback instanceof Boolean)) {
				throw new IllegalArgumentException("Provider '" + id + "' stopFallbackIfProfileExists must be a boolean");
			}
			providers.add(new Provider(id, type, apiRoot, Boolean.TRUE.equals(stopFallback)));
		}
		if (providers.isEmpty()) {
			throw new IllegalArgumentException("multiAuth.json must configure at least one provider");
		}

		return new MultiAuthConfig(providers, timeoutSeconds * 1000, continueOnUnavailable);
	}

	public List<Provider> getProviders() {
		return providers;
	}

	public int getTimeoutMillis() {
		return timeoutMillis;
	}

	public boolean shouldContinueOnProviderUnavailable() {
		return continueOnProviderUnavailable;
	}

	public String getMetadataApiRoot() {
		for (Provider provider : providers) {
			if (provider.getType() == ProviderType.YGGDRASIL) {
				return provider.getApiRoot();
			}
		}
		throw new IllegalArgumentException("multiAuth.json must configure at least one Yggdrasil provider for the Minecraft authentication API");
	}

	public MultiAuthConfig withResolvedMetadataApiRoot(String apiRoot) {
		List<Provider> resolvedProviders = new ArrayList<>(providers);
		for (int i = 0; i < resolvedProviders.size(); i++) {
			Provider provider = resolvedProviders.get(i);
			if (provider.getType() == ProviderType.YGGDRASIL) {
				resolvedProviders.set(i, new Provider(provider.getId(), provider.getType(), apiRoot,
						provider.shouldStopFallbackIfProfileExists()));
				return new MultiAuthConfig(resolvedProviders, timeoutMillis, continueOnProviderUnavailable);
			}
		}
		throw new IllegalArgumentException("multiAuth.json must configure at least one Yggdrasil provider for the Minecraft authentication API");
	}
}

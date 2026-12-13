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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class MultiAuthConfigTest {

	@Test
	public void testCreatesEditableDefaultAndDoesNotOverwriteExistingConfig(@TempDir Path tempDir) throws Exception {
		Path configPath = tempDir.resolve("multiAuth.json");
		MultiAuthConfig config = MultiAuthConfig.loadOrCreate(configPath);
		String json = new String(Files.readAllBytes(configPath), java.nio.charset.StandardCharsets.UTF_8);

		assertEquals(2, config.getProviders().size());
		assertEquals(MultiAuthConfig.ProviderType.MOJANG, config.getProviders().get(0).getType());
		assertEquals("https://auth.example/", config.getMetadataApiRoot());
		assertTrue(json.contains("\"type\": \"mojang\""));
		assertTrue(json.contains("\"type\": \"yggdrasil\""));

		Files.write(configPath, "{\"version\":1,\"providers\":[{\"id\":\"custom\",\"type\":\"yggdrasil\",\"apiRoot\":\"https://edited.example/\"}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
		assertEquals("https://edited.example/", MultiAuthConfig.loadOrCreate(configPath).getMetadataApiRoot());
	}

	@Test
	public void testDefaultsSchemeLessApiRootToHttps(@TempDir Path tempDir) throws Exception {
		Path configPath = tempDir.resolve("multiAuth.json");
		Files.write(configPath, "{\"version\":1,\"providers\":[{\"id\":\"custom\",\"type\":\"yggdrasil\",\"apiRoot\":\"ely.by\"}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));

		assertEquals("https://ely.by/", MultiAuthConfig.loadOrCreate(configPath).getMetadataApiRoot());
	}

	@Test
	public void testReplacesMetadataProviderRootWithResolvedRoot(@TempDir Path tempDir) throws Exception {
		Path configPath = tempDir.resolve("multiAuth.json");
		Files.write(configPath, "{\"version\":1,\"providers\":[{\"id\":\"custom\",\"type\":\"yggdrasil\",\"apiRoot\":\"https://ely.by\"}]}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
		MultiAuthConfig config = MultiAuthConfig.loadOrCreate(configPath);

		assertEquals("https://account.ely.by/api/authlib-injector/",
				config.withResolvedMetadataApiRoot("https://account.ely.by/api/authlib-injector/").getMetadataApiRoot());
		assertEquals("https://ely.by/", config.getMetadataApiRoot());
	}
}

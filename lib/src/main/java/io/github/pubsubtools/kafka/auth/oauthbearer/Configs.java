package io.github.pubsubtools.kafka.auth.oauthbearer;

import java.util.Arrays;
import java.util.Locale;
import java.util.Map;

import org.apache.kafka.common.config.ConfigException;

final class Configs {
	private Configs() {
	}

	/** A case-insensitive enum config; an unknown value fails the broker's startup. */
	static <E extends Enum<E>> E enumValue(Map<String, ?> configs, String name, Class<E> type, E defaultValue) {
		Object value = configs.get(name);
		if (null == value || value.toString().isBlank()) {
			return defaultValue;
		}
		try {
			return Enum.valueOf(type, value.toString().trim().toUpperCase(Locale.ROOT));
		} catch (IllegalArgumentException e) {
			throw new ConfigException(name, value, "expected one of " + Arrays.toString(type.getEnumConstants()).toLowerCase(Locale.ROOT));
		}
	}
}

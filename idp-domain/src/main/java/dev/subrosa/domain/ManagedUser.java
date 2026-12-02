package dev.subrosa.domain;

import java.util.UUID;

/** User administration snapshot containing no credentials or authentication state. */
public record ManagedUser(UUID id, String username, String email, boolean enabled, long version) {}

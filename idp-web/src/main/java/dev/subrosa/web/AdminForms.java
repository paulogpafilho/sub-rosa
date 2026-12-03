package dev.subrosa.web;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

final class AdminForms {
  private AdminForms() {}

  static Set<String> values(String input) {
    if (input == null || input.isBlank()) {
      return Set.of();
    }
    if (input.length() > 20000) {
      throw new IllegalArgumentException("The list is too long");
    }
    var entries = Arrays.asList(input.strip().split("\\s+"));
    var values = new HashSet<>(entries);
    if (values.size() != entries.size() || values.size() > 100) {
      throw new IllegalArgumentException("Use at most 100 unique entries separated by whitespace");
    }
    return Set.copyOf(values);
  }
}

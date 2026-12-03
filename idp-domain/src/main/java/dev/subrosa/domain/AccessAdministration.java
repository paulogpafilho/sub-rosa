package dev.subrosa.domain;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Versioned console access changes, committed together with identifier-only audit events. */
public interface AccessAdministration {
  /** Lists groups in name order. */
  List<Group> groups();

  /** Lists applications in name order. */
  List<Application> applications();

  /** Lists roles and their entitlements in name order. */
  List<Role> roles();

  /** Creates or edits a group using its last read version. */
  void saveGroup(Group group, String actor);

  /** Creates or edits an application using its last read version. */
  void saveApplication(Application application, String actor);

  /** Creates or edits a role and its entitlements using its last read version. */
  void saveRole(Role role, String actor);

  /** Deletes a group and its memberships and grants at the supplied version. */
  void deleteGroup(UUID id, long version, String actor);

  /** Deletes an application and its dependent registrations and access at the supplied version. */
  void deleteApplication(UUID id, long version, String actor);

  /** Deletes a role and its entitlements and assignments at the supplied version. */
  void deleteRole(UUID id, long version, String actor);

  /** Returns member identifiers without exposing credentials. */
  Set<UUID> members(UUID groupId);

  /** Returns direct user or group assignment identifiers. */
  Set<UUID> assignments(UUID roleId, boolean group);

  /** Changes membership idempotently, checking and advancing the group's optimistic version. */
  void membership(UUID groupId, long version, UUID userId, boolean present, String actor);

  /** Changes an assignment idempotently, checking and advancing the role's optimistic version. */
  void assignment(
      UUID roleId, long version, UUID subjectId, boolean group, boolean present, String actor);
}

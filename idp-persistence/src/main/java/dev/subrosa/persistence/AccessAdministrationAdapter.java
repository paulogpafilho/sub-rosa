package dev.subrosa.persistence;

import dev.subrosa.domain.AccessAdministration;
import dev.subrosa.domain.Application;
import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.Group;
import dev.subrosa.domain.Role;
import java.time.Clock;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/** Keeps console access mutations and their audit events in the same database transaction. */
@Repository
@Transactional
public class AccessAdministrationAdapter implements AccessAdministration {
  private final JpaGroupRepository groups;
  private final JpaApplicationRepository applications;
  private final JpaRoleRepository roles;
  private final JdbcTemplate jdbc;
  private final AuditLog audit;
  private final Clock clock;

  /** Uses existing aggregate persistence, transaction manager and audit sink. */
  public AccessAdministrationAdapter(
      JpaGroupRepository groups,
      JpaApplicationRepository applications,
      JpaRoleRepository roles,
      JdbcTemplate jdbc,
      AuditLog audit,
      Clock clock) {
    this.groups = groups;
    this.applications = applications;
    this.roles = roles;
    this.jdbc = jdbc;
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  @Transactional(readOnly = true)
  public List<Group> groups() {
    return groups.findAll(Sort.by("name", "id")).stream().map(AccessMapper::toDomain).toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<Application> applications() {
    return applications.findAll(Sort.by("name", "id")).stream()
        .map(AccessMapper::toDomain)
        .toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<Role> roles() {
    return roles.findAll(Sort.by("name", "id")).stream().map(AccessMapper::toDomain).toList();
  }

  @Override
  public void saveGroup(Group group, String actor) {
    requireVersion(group.version());
    groups.saveAndFlush(AccessMapper.toEntity(group));
    event(
        group.version() == null ? AuditEvent.Type.GROUP_CREATED : AuditEvent.Type.GROUP_UPDATED,
        actor,
        "group:" + group.id());
  }

  @Override
  public void saveApplication(Application application, String actor) {
    requireVersion(application.version());
    applications.saveAndFlush(AccessMapper.toEntity(application));
    event(
        application.version() == null
            ? AuditEvent.Type.APPLICATION_CREATED
            : AuditEvent.Type.APPLICATION_UPDATED,
        actor,
        "application:" + application.id());
  }

  @Override
  public void saveRole(Role role, String actor) {
    requireVersion(role.version());
    roles.saveAndFlush(AccessMapper.toEntity(role));
    event(
        role.version() == null ? AuditEvent.Type.ROLE_CREATED : AuditEvent.Type.ROLE_UPDATED,
        actor,
        "role:" + role.id());
  }

  @Override
  public void deleteGroup(UUID id, long version, String actor) {
    changed(jdbc.update("DELETE FROM groups WHERE id=? AND version=?", id, version));
    event(AuditEvent.Type.GROUP_DELETED, actor, "group:" + id);
  }

  @Override
  public void deleteApplication(UUID id, long version, String actor) {
    changed(jdbc.update("DELETE FROM applications WHERE id=? AND version=?", id, version));
    event(AuditEvent.Type.APPLICATION_DELETED, actor, "application:" + id);
  }

  @Override
  public void deleteRole(UUID id, long version, String actor) {
    changed(jdbc.update("DELETE FROM roles WHERE id=? AND version=?", id, version));
    event(AuditEvent.Type.ROLE_DELETED, actor, "role:" + id);
  }

  @Override
  @Transactional(readOnly = true)
  public Set<UUID> members(UUID groupId) {
    return new HashSet<>(
        jdbc.queryForList("SELECT user_id FROM user_groups WHERE group_id=?", UUID.class, groupId));
  }

  @Override
  @Transactional(readOnly = true)
  public Set<UUID> assignments(UUID roleId, boolean group) {
    return new HashSet<>(
        jdbc.queryForList(
            group
                ? "SELECT group_id FROM group_roles WHERE role_id=?"
                : "SELECT user_id FROM user_roles WHERE role_id=?",
            UUID.class,
            roleId));
  }

  @Override
  public void membership(UUID groupId, long version, UUID userId, boolean present, String actor) {
    changed(
        jdbc.update(
            "UPDATE groups SET version=version+1 WHERE id=? AND version=?", groupId, version));
    int count =
        jdbc.update(
            present
                ? "INSERT INTO user_groups (group_id,user_id) VALUES (?,?) ON CONFLICT DO NOTHING"
                : "DELETE FROM user_groups WHERE group_id=? AND user_id=?",
            groupId,
            userId);
    if (count > 0) {
      event(
          present ? AuditEvent.Type.GROUP_MEMBER_ADDED : AuditEvent.Type.GROUP_MEMBER_REMOVED,
          actor,
          "group:" + groupId + "/user:" + userId);
    }
  }

  @Override
  public void assignment(
      UUID roleId, long version, UUID subjectId, boolean group, boolean present, String actor) {
    changed(
        jdbc.update(
            "UPDATE roles SET version=version+1 WHERE id=? AND version=?", roleId, version));
    String sql;
    if (group) {
      sql =
          present
              ? "INSERT INTO group_roles (role_id,group_id) VALUES (?,?) ON CONFLICT DO NOTHING"
              : "DELETE FROM group_roles WHERE role_id=? AND group_id=?";
    } else {
      sql =
          present
              ? "INSERT INTO user_roles (role_id,user_id) VALUES (?,?) ON CONFLICT DO NOTHING"
              : "DELETE FROM user_roles WHERE role_id=? AND user_id=?";
    }
    if (jdbc.update(sql, roleId, subjectId) > 0) {
      event(
          present ? AuditEvent.Type.ROLE_ASSIGNED : AuditEvent.Type.ROLE_REVOKED,
          actor,
          "role:" + roleId + (group ? "/group:" : "/user:") + subjectId);
    }
  }

  private static void requireVersion(Long version) {
    if (version != null && version < 0) {
      throw new IllegalArgumentException("Invalid version");
    }
  }

  private static void changed(int rows) {
    if (rows != 1) {
      throw new OptimisticLockingFailureException(
          "This record changed. Reload before trying again.");
    }
  }

  private void event(AuditEvent.Type type, String actor, String target) {
    audit.append(new AuditEvent(clock.instant(), type, actor, target));
  }
}

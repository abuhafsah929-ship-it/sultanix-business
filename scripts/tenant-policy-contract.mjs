const TENANT_TABLES = [
  ['public', 'audit_events'],
  ['public', 'branch_memberships'],
  ['public', 'branches'],
  ['public', 'business_memberships'],
  ['public', 'businesses'],
  ['public', 'customers'],
  ['public', 'employees'],
  ['public', 'financial_records'],
  ['public', 'inventory_items'],
  ['public', 'permissions'],
  ['public', 'role_permissions'],
  ['public', 'roles'],
  ['public', 'user_identities'],
  ['public', 'users'],
  ['sultanix', 'context_signing_keys'],
]

const policy = (schema, table, name, command, roles, using, check) => ({
  schemaname: schema,
  tablename: table,
  policyname: name,
  cmd: command,
  roles,
  permissive: true,
  qual: using,
  with_check: check,
})

const allTenantPolicies = TENANT_TABLES.map(([schema, table]) =>
  policy(schema, table, schema === 'sultanix' ? 'context_keys_migrator_all' : `${table}_migrator_all`,
    'ALL', ['sultanix_migrator'], 'true', 'true'))
const contextOwnerPolicies = [
  ['public', 'users', 'users_context_owner_read'],
  ['public', 'user_identities', 'identities_context_owner_read'],
  ['public', 'business_memberships', 'memberships_context_owner_read'],
  ['public', 'branches', 'branches_context_owner_read'],
  ['public', 'branch_memberships', 'branch_memberships_context_owner_read'],
  ['public', 'roles', 'roles_context_owner_read'],
  ['public', 'role_permissions', 'role_permissions_context_owner_read'],
  ['public', 'permissions', 'permissions_context_owner_read'],
  ['sultanix', 'context_signing_keys', 'context_keys_context_owner_read'],
].map(([schema, table, name]) => policy(schema, table, name, 'SELECT', ['sultanix_context_owner'], 'true', null))

const appPolicies = []
function crudPolicies({ table, prefix = table, scope, readScope = scope, writeScope = scope, readPermission, writePermission }) {
  const predicate = (permission, policyScope) => `sultanix.context_valid() AND ${policyScope} AND sultanix.current_permission() = '${permission}'`
  const read = predicate(readPermission, readScope)
  const write = predicate(writePermission, writeScope)
  appPolicies.push(policy('public', table, `${prefix}_read`, 'SELECT', ['sultanix_app'], read, null))
  appPolicies.push(policy('public', table, `${prefix}_insert`, 'INSERT', ['sultanix_app'], null, write))
  appPolicies.push(policy('public', table, `${prefix}_update`, 'UPDATE', ['sultanix_app'], write, write))
  appPolicies.push(policy('public', table, `${prefix}_delete`, 'DELETE', ['sultanix_app'], write, null))
}

crudPolicies({ table: 'businesses', scope: 'id = sultanix.current_business_id()', readPermission: 'business.read', writePermission: 'business.manage' })
crudPolicies({ table: 'branches', scope: 'business_id = sultanix.current_business_id()', readScope: 'business_id = sultanix.current_business_id() AND id = sultanix.current_branch_id()', readPermission: 'branch.read', writePermission: 'branch.manage' })
crudPolicies({ table: 'roles', scope: 'business_id = sultanix.current_business_id()', readPermission: 'roles.manage', writePermission: 'roles.manage' })

const businessMembershipRead = "sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() IN ('membership.read', 'membership.manage')"
const branchMembershipRead = "sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() IN ('membership.read', 'membership.manage')"
crudPolicies({ table: 'business_memberships', scope: 'business_id = sultanix.current_business_id()', readPermission: 'membership.manage', writePermission: 'membership.manage' })
appPolicies[appPolicies.length - 4] = policy('public', 'business_memberships', 'business_memberships_read', 'SELECT', ['sultanix_app'], businessMembershipRead, null)
crudPolicies({ table: 'branch_memberships', scope: 'business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id()', readPermission: 'membership.manage', writePermission: 'membership.manage' })
appPolicies[appPolicies.length - 4] = policy('public', 'branch_memberships', 'branch_memberships_read', 'SELECT', ['sultanix_app'], branchMembershipRead, null)
crudPolicies({ table: 'role_permissions', scope: 'business_id = sultanix.current_business_id()', readPermission: 'roles.manage', writePermission: 'roles.manage' })
crudPolicies({ table: 'customers', scope: 'business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id()', readPermission: 'customers.read', writePermission: 'customers.write' })
crudPolicies({ table: 'employees', scope: 'business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id()', readPermission: 'employees.read', writePermission: 'employees.write' })
crudPolicies({ table: 'inventory_items', prefix: 'inventory', scope: 'business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id()', readPermission: 'inventory.read', writePermission: 'inventory.write' })
crudPolicies({ table: 'financial_records', prefix: 'finance', scope: 'business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id()', readPermission: 'finance.read', writePermission: 'finance.write' })

const auditRead = "sultanix.context_valid() AND business_id = sultanix.current_business_id() AND (branch_id IS NULL OR branch_id = sultanix.current_branch_id()) AND sultanix.current_permission() = 'audit.read'"
const auditInsert = "sultanix.context_valid() AND business_id = sultanix.current_business_id() AND (branch_id IS NULL OR branch_id = sultanix.current_branch_id()) AND actor_user_id = sultanix.current_user_id() AND sultanix.current_permission() IN ('business.manage', 'branch.manage', 'membership.manage', 'roles.manage', 'sales.write', 'customers.write', 'employees.write', 'inventory.write', 'finance.write')"
appPolicies.push(policy('public', 'audit_events', 'audit_events_read', 'SELECT', ['sultanix_app'], auditRead, null))
appPolicies.push(policy('public', 'audit_events', 'audit_events_insert', 'INSERT', ['sultanix_app'], null, auditInsert))

export const TENANT_POLICY_CONTRACT = [...allTenantPolicies, ...contextOwnerPolicies, ...appPolicies]
export const TENANT_TABLE_INVENTORY = TENANT_TABLES.map(([schema, table]) => `${schema}.${table}`).sort()

const tokenizeExpression = (expression) => {
  const tokens = []
  for (let index = 0; index < expression.length;) {
    const character = expression[index]
    if (/\s/.test(character)) {
      index += 1
      continue
    }
    if (character === "'") {
      const start = index++
      while (index < expression.length) {
        if (expression[index] === "'" && expression[index + 1] === "'") {
          index += 2
        } else if (expression[index] === "'") {
          index += 1
          break
        } else {
          index += 1
        }
      }
      tokens.push(`literal:${expression.slice(start, index)}`)
      continue
    }
    if (character === '"') {
      const start = index++
      while (index < expression.length) {
        if (expression[index] === '"' && expression[index + 1] === '"') {
          index += 2
        } else if (expression[index] === '"') {
          index += 1
          break
        } else {
          index += 1
        }
      }
      tokens.push(`quoted-identifier:${expression.slice(start, index)}`)
      continue
    }
    const identifier = expression.slice(index).match(/^[A-Za-z_][A-Za-z0-9_$]*/)?.[0]
    if (identifier) {
      tokens.push(identifier.toLowerCase())
      index += identifier.length
      continue
    }
    const operator = ['::', '<=', '>=', '<>', '!=', '||'].find((candidate) =>
      expression.startsWith(candidate, index))
    if (operator) {
      tokens.push(operator)
      index += operator.length
      continue
    }
    tokens.push(character)
    index += 1
  }
  return tokens
}

const matchingParentheses = (tokens) => {
  const stack = []
  const pairs = new Map()
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index] === '(') stack.push(index)
    if (tokens[index] === ')' && stack.length) {
      const open = stack.pop()
      pairs.set(open, index)
    }
  }
  return pairs
}

const hasTopLevelBooleanOperator = (tokens, start, end) => {
  let depth = 0
  for (let index = start; index < end; index += 1) {
    if (tokens[index] === '(') depth += 1
    else if (tokens[index] === ')') depth -= 1
    else if (depth === 0 && ['and', 'or'].includes(tokens[index])) return true
  }
  return false
}

const normalizeExpression = (value) => {
  let tokens = tokenizeExpression(String(value ?? ''))

  // pg_get_expr renders IN lists as = ANY (ARRAY[...]); normalize that
  // deparser form without rewriting words inside SQL string literals.
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index] !== 'in' || tokens[index + 1] !== '(') continue
    const pairs = matchingParentheses(tokens)
    const close = pairs.get(index + 1)
    if (close === undefined) continue
    tokens.splice(index, close - index + 1, '=', 'any', '(', 'array', '[',
      ...tokens.slice(index + 2, close), ']', ')')
  }

  // PostgreSQL adds an explicit text cast to deparsed unknown string literals.
  const deparsedTokens = tokens
  tokens = deparsedTokens.filter((token, index) =>
    !(token === '::' && deparsedTokens[index + 1] === 'text'
      && deparsedTokens[index - 1]?.startsWith('literal:'))
      && !(token === 'text' && deparsedTokens[index - 1] === '::'
        && deparsedTokens[index - 2]?.startsWith('literal:')))

  // Remove only redundant wrappers around non-Boolean subexpressions and one
  // optional outer wrapper. Keep every parenthesis that groups AND/OR terms.
  let changed = true
  while (changed) {
    changed = false
    const pairs = matchingParentheses(tokens)
    for (const [open, close] of [...pairs].sort(([left], [right]) => right - left)) {
      const wrapsWholeExpression = open === 0 && close === tokens.length - 1
      const previous = tokens[open - 1]
      const isCallOrOperatorGroup = previous !== undefined
        && !['and', 'or', 'not', 'in', 'is', 'when', 'then', 'else'].includes(previous)
        && (/^[a-z_]/i.test(previous) || [')', ']'].includes(previous))
      if (wrapsWholeExpression || (!isCallOrOperatorGroup
        && !hasTopLevelBooleanOperator(tokens, open + 1, close))) {
        tokens.splice(close, 1)
        tokens.splice(open, 1)
        changed = true
        break
      }
    }
  }

  return tokens.join('\u001f')
}
const sorted = (values) => [...values].sort()
const serialize = (row) => JSON.stringify({
  schema: row.schemaname,
  table: row.tablename,
  name: row.policyname,
  command: row.cmd,
  roles: sorted(row.roles),
  permissive: row.permissive === true || row.permissive === 'PERMISSIVE',
  using: normalizeExpression(row.qual),
  check: normalizeExpression(row.with_check),
})

export function assertTenantRelationSecurity(rows) {
  if (!Array.isArray(rows) || rows.some((row) => typeof row.object_name !== 'string'
    || typeof row.relkind !== 'string' || typeof row.relrowsecurity !== 'boolean'
    || typeof row.relforcerowsecurity !== 'boolean')) {
    throw new Error('Tenant relation security catalog is incomplete.')
  }
  const tables = rows.filter((row) => ['r', 'p'].includes(row.relkind))
  const actual = tables.map((row) => row.object_name).sort()
  if (actual.length !== TENANT_TABLE_INVENTORY.length
    || JSON.stringify(actual) !== JSON.stringify(TENANT_TABLE_INVENTORY)
    || tables.some((row) => !row.relrowsecurity || !row.relforcerowsecurity)) {
    throw new Error('Tenant tables must exactly match the protected inventory and have ENABLE ROW LEVEL SECURITY plus FORCE ROW LEVEL SECURITY.')
  }
}

export function assertTenantPolicyCatalog(rows) {
  if (!Array.isArray(rows) || rows.some((row) =>
    typeof row.schemaname !== 'string' || typeof row.tablename !== 'string'
      || typeof row.policyname !== 'string' || typeof row.cmd !== 'string'
      || !Array.isArray(row.roles) || typeof row.permissive !== 'boolean' && row.permissive !== 'PERMISSIVE'
      || row.qual !== null && typeof row.qual !== 'string'
      || row.with_check !== null && typeof row.with_check !== 'string')) {
    throw new Error('Tenant RLS policy catalog is incomplete.')
  }
  const expected = TENANT_POLICY_CONTRACT.map(serialize)
  const actual = rows.map(serialize)
  if (actual.length !== expected.length || sorted(actual).join('\n') !== sorted(expected).join('\n')) {
    throw new Error('Tenant RLS policies do not exactly match the approved protected-table policy inventory.')
  }
}

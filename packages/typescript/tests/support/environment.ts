/**
 * Environment-variable helper for tests.
 *
 * `process.env.X = undefined` stores the string "undefined", so restoring a variable that was
 * unset has to `delete` it. `useEnvironment` snapshots the variables VibeShield reads, lets a
 * test set or clear them, and `restore()` puts back exactly what was there (including "unset").
 */

const ENVIRONMENT_VARIABLES = ['NODE_ENV', 'ENV', 'PYTHON_ENV', 'VIBESHIELD_ENV'] as const;

type EnvironmentName = (typeof ENVIRONMENT_VARIABLES)[number];
export type EnvironmentValues = Partial<Record<EnvironmentName, string | undefined>>;

export interface EnvironmentHandle {
  /** Clears all four variables, then sets the given ones. */
  set(values: EnvironmentValues): void;
  restore(): void;
}

function assign(name: string, value: string | undefined): void {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

export function useEnvironment(): EnvironmentHandle {
  const saved = ENVIRONMENT_VARIABLES.map((name) => [name, process.env[name]] as const);
  return {
    set(values) {
      for (const name of ENVIRONMENT_VARIABLES) assign(name, values[name]);
    },
    restore() {
      for (const [name, value] of saved) assign(name, value);
    },
  };
}

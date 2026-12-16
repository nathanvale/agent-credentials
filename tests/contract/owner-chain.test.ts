import { describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkOwnerChain } from "../../src/shared/owner-chain.ts";
import { validateRootChain } from "../../src/policy/root-chain.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import { seededRandomness } from "../support/launch-plan-fixtures.ts";
import {
  cleanChain,
  expectedOwnerChainCheck,
  generateOwnerChain,
  type OwnerChainCondition,
  type OwnerChainWorkspace,
  type OwnerExpectation,
  ownerExpectations,
  type PlantedChain,
  plantOwnerChain,
  removeOwnerChain,
  replaceWithLink,
  serviceUid,
  strangerUid,
} from "../support/owner-chain-fixtures.ts";

const everyExpectation: readonly (readonly [string, OwnerExpectation])[] = [
  ["root-only", ownerExpectations.rootOnly],
  ["root-only-private", ownerExpectations.rootOnlyPrivate],
  ["root-and-service-user", ownerExpectations.rootAndServiceUser],
];

const leafShapes = ["file", "folder"] as const;

function checkPlanted(
  chain: PlantedChain,
  expected: OwnerExpectation,
  disturb: (workspace: OwnerChainWorkspace) => void = () => undefined,
): {
  readonly check: ReturnType<typeof checkOwnerChain>;
  readonly workspace: OwnerChainWorkspace;
} {
  const workspace = plantOwnerChain(chain);
  try {
    disturb(workspace);
    return {
      check: checkOwnerChain({
        host: workspace.host,
        path: requireAbsolutePath(workspace.leafPath, "leaf"),
        expected,
      }),
      workspace,
    };
  } finally {
    removeOwnerChain(workspace);
  }
}

function withLeaf(
  shape: "file" | "folder",
  change: Partial<PlantedChain["leaf"]> = {},
): PlantedChain {
  return { ...cleanChain, leaf: { ...cleanChain.leaf, shape, ...change } };
}

function withInnerFolder(
  change: Partial<PlantedChain["folders"][number]>,
): PlantedChain {
  const [outer, inner] = cleanChain.folders;
  if (outer === undefined || inner === undefined) {
    throw new Error("The clean chain needs two folders.");
  }
  return { ...cleanChain, folders: [outer, { ...inner, ...change }] };
}

describe("checkOwnerChain passes a clean chain", () => {
  for (const [name, expected] of everyExpectation) {
    test.each(leafShapes)(
      `${name}: root-owned folders and a root-owned private leaf %s pass`,
      (shape) => {
        expect(checkPlanted(withLeaf(shape), expected).check).toEqual({
          ok: true,
        });
      },
    );
  }
});

describe("checkOwnerChain refuses a broken ancestor folder under every expectation", () => {
  const folderFaults: readonly (readonly [
    string,
    Partial<PlantedChain["folders"][number]>,
    OwnerChainCondition,
  ])[] = [
    ["not owned by root", { owner: strangerUid }, "owner"],
    ["owned by the Service user", { owner: serviceUid }, "owner"],
    ["group-writable", { sharedBits: 0o075 }, "group-write"],
    ["world-writable", { sharedBits: 0o057 }, "world-write"],
  ];

  for (const [name, expected] of everyExpectation) {
    test.each(folderFaults)(
      `${name}: an ancestor folder %s is refused and named`,
      (_title, change, condition) => {
        const { check, workspace } = checkPlanted(
          withInnerFolder(change),
          expected,
        );
        expect(check).toEqual({
          ok: false,
          component: workspace.componentPath(1),
          role: "folder",
          condition,
        });
      },
    );

    test(`${name}: an ancestor folder that is a link is refused and named`, () => {
      const { check, workspace } = checkPlanted(
        cleanChain,
        expected,
        (planted) => {
          const real = join(planted.root, "real-inner");
          replaceWithLink(planted.componentPath(1), real);
        },
      );
      expect(check).toEqual({
        ok: false,
        component: workspace.componentPath(1),
        role: "folder",
        condition: "linked",
      });
    });

    test(`${name}: an ancestor that is a file, not a folder, is refused and named`, () => {
      const { check, workspace } = checkPlanted(
        cleanChain,
        expected,
        (planted) => {
          rmSync(planted.componentPath(1), { recursive: true });
          writeFileSync(planted.componentPath(1), "not a folder");
        },
      );
      expect(check).toEqual({
        ok: false,
        component: workspace.componentPath(1),
        role: "folder",
        condition: "not-folder",
      });
    });

    test(`${name}: a missing ancestor folder is refused and named`, () => {
      const { check, workspace } = checkPlanted(
        cleanChain,
        expected,
        (planted) => {
          rmSync(planted.componentPath(1), { recursive: true });
        },
      );
      expect(check).toEqual({
        ok: false,
        component: workspace.componentPath(1),
        role: "folder",
        condition: "missing",
      });
    });
  }

  test("an ancestor folder readable by group and world passes: read bits are refused only on a private leaf", () => {
    expect(
      checkPlanted(
        withInnerFolder({ sharedBits: 0o055 }),
        ownerExpectations.rootOnlyPrivate,
      ).check,
    ).toEqual({ ok: true });
  });
});

describe("checkOwnerChain refuses a broken leaf, one condition at a time", () => {
  const leafFaults: readonly (readonly [
    string,
    OwnerExpectation,
    string,
    Partial<PlantedChain["leaf"]>,
    OwnerChainCondition,
  ])[] = [
    [
      "root-only",
      ownerExpectations.rootOnly,
      "not owned by root",
      { owner: strangerUid },
      "owner",
    ],
    [
      "root-only",
      ownerExpectations.rootOnly,
      "owned by the Service user",
      { owner: serviceUid },
      "owner",
    ],
    [
      "root-only",
      ownerExpectations.rootOnly,
      "group-writable",
      { sharedBits: 0o020 },
      "group-write",
    ],
    [
      "root-only",
      ownerExpectations.rootOnly,
      "world-writable",
      { sharedBits: 0o002 },
      "world-write",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "not owned by root",
      { owner: strangerUid },
      "owner",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "group-writable",
      { sharedBits: 0o020 },
      "group-write",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "world-writable",
      { sharedBits: 0o002 },
      "world-write",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "group-readable",
      { sharedBits: 0o040 },
      "group-read",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "world-readable",
      { sharedBits: 0o004 },
      "world-read",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "group-executable",
      { sharedBits: 0o010 },
      "group-execute",
    ],
    [
      "root-only-private",
      ownerExpectations.rootOnlyPrivate,
      "world-executable",
      { sharedBits: 0o001 },
      "world-execute",
    ],
    [
      "root-and-service-user",
      ownerExpectations.rootAndServiceUser,
      "owned by neither root nor the Service user",
      { owner: strangerUid },
      "owner",
    ],
    [
      "root-and-service-user",
      ownerExpectations.rootAndServiceUser,
      "world-writable",
      { sharedBits: 0o002 },
      "world-write",
    ],
  ];

  for (const shape of leafShapes) {
    test.each(leafFaults)(
      `%s: a leaf ${shape} %s%s is refused and named`,
      (_name, expected, _title, change, condition) => {
        const { check, workspace } = checkPlanted(
          withLeaf(shape, change),
          expected,
        );
        expect(check).toEqual({
          ok: false,
          component: workspace.leafPath,
          role: "leaf",
          condition,
        });
      },
    );
  }

  for (const [name, expected] of everyExpectation) {
    test(`${name}: a leaf that is a link is refused and named`, () => {
      const { check, workspace } = checkPlanted(
        cleanChain,
        expected,
        (planted) => {
          const real = join(planted.root, "real-leaf");
          writeFileSync(real, "real");
          replaceWithLink(planted.leafPath, real);
        },
      );
      expect(check).toEqual({
        ok: false,
        component: workspace.leafPath,
        role: "leaf",
        condition: "linked",
      });
    });

    test(`${name}: a missing leaf is refused and named`, () => {
      const { check, workspace } = checkPlanted(
        cleanChain,
        expected,
        (planted) => {
          rmSync(planted.leafPath);
        },
      );
      expect(check).toEqual({
        ok: false,
        component: workspace.leafPath,
        role: "leaf",
        condition: "missing",
      });
    });
  }

  test("root-only: a leaf readable by group and world passes", () => {
    expect(
      checkPlanted(
        withLeaf("file", { sharedBits: 0o055 }),
        ownerExpectations.rootOnly,
      ).check,
    ).toEqual({ ok: true });
  });

  test("root-and-service-user: a leaf owned by the Service user passes", () => {
    expect(
      checkPlanted(
        withLeaf("folder", { owner: serviceUid }),
        ownerExpectations.rootAndServiceUser,
      ).check,
    ).toEqual({ ok: true });
  });

  test("root-and-service-user: a group-writable leaf passes", () => {
    expect(
      checkPlanted(
        withLeaf("folder", { sharedBits: 0o070 }),
        ownerExpectations.rootAndServiceUser,
      ).check,
    ).toEqual({ ok: true });
  });

  test("root-and-service-user with no Service user yet: a leaf owned by that later user is refused", () => {
    const { check, workspace } = checkPlanted(
      withLeaf("folder", { owner: serviceUid }),
      { kind: "root-and-service-user", serviceUser: { kind: "absent" } },
    );
    expect(check).toEqual({
      ok: false,
      component: workspace.leafPath,
      role: "leaf",
      condition: "owner",
    });
  });
});

describe("checkOwnerChain stays inside the chain top", () => {
  test("a path outside the chain top is refused", () => {
    const workspace = plantOwnerChain(cleanChain);
    try {
      const outside = join(workspace.root, "outside");
      writeFileSync(outside, "outside");
      expect(
        checkOwnerChain({
          host: workspace.host,
          path: requireAbsolutePath(outside, "outside"),
          expected: ownerExpectations.rootOnly,
        }),
      ).toEqual({
        ok: false,
        component: outside,
        role: "leaf",
        condition: "outside-chain-top",
      });
    } finally {
      removeOwnerChain(workspace);
    }
  });

  test("the chain top itself is refused as a leaf", () => {
    const workspace = plantOwnerChain(cleanChain);
    try {
      expect(
        checkOwnerChain({
          host: workspace.host,
          path: workspace.host.chainTop,
          expected: ownerExpectations.rootOnly,
        }),
      ).toEqual({
        ok: false,
        component: workspace.chainTop,
        role: "leaf",
        condition: "outside-chain-top",
      });
    } finally {
      removeOwnerChain(workspace);
    }
  });
});

describe("checkOwnerChain over generated chains", () => {
  test("300 generated chains of owners and modes get the verdict an independent model gives, naming the first broken component from the top", () => {
    const random = seededRandomness(0x0a_c1_02);
    const verdicts = new Map<string, number>();
    for (let round = 0; round < 300; round += 1) {
      const chain = generateOwnerChain(random);
      const [, expected] = random.pick(everyExpectation);
      const workspace = plantOwnerChain(chain);
      try {
        const check = checkOwnerChain({
          host: workspace.host,
          path: requireAbsolutePath(workspace.leafPath, "leaf"),
          expected,
        });
        expect({ round, chain, check }).toEqual({
          round,
          chain,
          check: expectedOwnerChainCheck(chain, workspace, expected),
        });
        const verdict = check.ok ? "ok" : `${check.role}:${check.condition}`;
        verdicts.set(verdict, (verdicts.get(verdict) ?? 0) + 1);
      } finally {
        removeOwnerChain(workspace);
      }
    }
    expect([...verdicts.keys()].sort()).toEqual([
      "folder:group-write",
      "folder:owner",
      "folder:world-write",
      "leaf:group-execute",
      "leaf:group-read",
      "leaf:group-write",
      "leaf:owner",
      "leaf:world-execute",
      "leaf:world-read",
      "leaf:world-write",
      "ok",
    ]);
  });
});

describe("validateRootChain keeps its verdict on the one owner chain walk", () => {
  test("a file under root-owned folders passes whatever the file's own owner", () => {
    const workspace = plantOwnerChain(
      withLeaf("file", { owner: strangerUid, sharedBits: 0o077 }),
    );
    try {
      expect(
        validateRootChain(
          requireAbsolutePath(workspace.leafPath, "leaf"),
          workspace.host,
        ),
      ).toBe(true);
    } finally {
      removeOwnerChain(workspace);
    }
  });

  test("a file under a group-writable folder is refused", () => {
    const workspace = plantOwnerChain(withInnerFolder({ sharedBits: 0o075 }));
    try {
      expect(
        validateRootChain(
          requireAbsolutePath(workspace.leafPath, "leaf"),
          workspace.host,
        ),
      ).toBe(false);
    } finally {
      removeOwnerChain(workspace);
    }
  });
});

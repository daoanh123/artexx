"use client";

import * as React from "react";

import { XIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import type { SkillItem } from "@/lib/types";

// SkillSetPicker selects a set of skills by folder name. A plain filtered
// checkbox list scales to the few hundred shipped skills better than chips,
// and "Select matching" lets a category grab every skill a search hits
// (for example "android" or "ad-").
export function SkillSetPicker({
  id,
  skills,
  value,
  onValueChange,
  disabled,
}: {
  id?: string;
  skills: SkillItem[];
  value: string[];
  onValueChange: (value: string[]) => void;
  disabled?: boolean;
}) {
  const { t: swt } = useI18n();
  const off = disabled ?? false;
  const [query, setQuery] = React.useState("");

  const selected = React.useMemo(() => new Set(value), [value]);
  // pinned is refreshed only when the parent replaces the value (for example a
  // new category), not after edits made in this picker.
  const [pinned, setPinned] = React.useState<Set<string>>(() => new Set(value));
  const editedHere = React.useRef(false);
  React.useEffect(() => {
    if (editedHere.current) editedHere.current = false;
    else setPinned(new Set(value));
  }, [value]);
  const change = (next: string[]) => {
    editedHere.current = true;
    onValueChange(next);
  };
  const known = React.useMemo(() => new Set(skills.map((skill) => skill.name)), [skills]);
  // Keep names that are selected but no longer on disk visible, so they can be removed.
  const missing = React.useMemo(() => value.filter((name) => !known.has(name)), [known, value]);

  const matches = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    // Skills that were selected when the set arrived (a category preset) come
    // first, then by name. Ticking a box here does not reorder the list.
    const sorted = [...skills].sort(
      (a, b) => Number(pinned.has(b.name)) - Number(pinned.has(a.name)) || a.name.localeCompare(b.name),
    );
    if (!q) return sorted;
    return sorted.filter(
      (skill) => skill.name.toLowerCase().includes(q) || (skill.description ?? "").toLowerCase().includes(q),
    );
  }, [pinned, query, skills]);

  const toggle = (name: string, on: boolean) => {
    if (on) {
      if (!selected.has(name)) change([...value, name]);
    } else {
      change(value.filter((item) => item !== name));
    }
  };

  const selectMatching = () => {
    const next = [...value];
    for (const skill of matches) if (!selected.has(skill.name)) next.push(skill.name);
    change(next);
  };

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          id={id}
          className="min-w-40 flex-1"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={swt("taskSkills.search")}
          disabled={disabled}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={off || matches.length === 0}
          onClick={selectMatching}
        >
          {swt("taskSkills.selectMatching", { count: matches.length })}
        </Button>
        <Button type="button" variant="ghost" size="sm" disabled={off || value.length === 0} onClick={() => change([])}>
          {swt("taskSkills.clear")}
        </Button>
      </div>
      <span className="text-muted-foreground text-xs">{swt("taskSkills.selected", { count: value.length })}</span>
      {missing.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {missing.map((name) => (
            <Badge key={name} variant="outline" className="gap-1">
              {name}
              <button
                type="button"
                aria-label={swt("taskSkills.clear")}
                disabled={disabled}
                onClick={() => toggle(name, false)}
              >
                <XIcon className="size-3" />
              </button>
            </Badge>
          ))}
        </div>
      )}
      <div className="max-h-64 overflow-y-auto rounded-md border">
        {matches.length === 0 ? (
          <p className="text-muted-foreground p-3 text-sm">{swt("taskSkills.empty")}</p>
        ) : (
          <ul className="divide-y">
            {matches.map((skill) => {
              const checkboxID = `${id ?? "skill"}-${skill.name}`;
              return (
                <li key={skill.name}>
                  <label
                    htmlFor={checkboxID}
                    className="hover:bg-muted/50 flex cursor-pointer items-start gap-2 px-3 py-2"
                  >
                    <Checkbox
                      id={checkboxID}
                      className="mt-0.5"
                      checked={selected.has(skill.name)}
                      disabled={disabled}
                      onCheckedChange={(checked) => toggle(skill.name, !!checked)}
                    />
                    <span className="flex min-w-0 flex-col">
                      <span className="truncate text-sm font-medium">{skill.name}</span>
                      {skill.description && (
                        <span className="text-muted-foreground line-clamp-2 text-xs" title={skill.description}>
                          {skill.description}
                        </span>
                      )}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}

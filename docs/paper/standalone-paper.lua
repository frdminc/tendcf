-- Pandoc filter for the academic PDF. The GitHub edition links to the same bibliography.
-- Supports explicit `-M paper_rev=<40-hex>` or `PAPER_REV=<40-hex>` (and optional
-- `-M paper_base_dir=<relpath>`) for detached source packets outside a git checkout.
local dir = pandoc.path.directory(PANDOC_SCRIPT_FILE)
local script_name = pandoc.path.filename(PANDOC_SCRIPT_FILE)

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function extract_text_meta(val, name)
  local t = pandoc.utils.type(val)
  if t == "string" then
    return val
  end
  if t == "Inlines" then
    local parts = {}
    for _, inl in ipairs(val) do
      if inl.t == "Str" then
        parts[#parts + 1] = inl.text
      elseif inl.t == "Space" then
        parts[#parts + 1] = " "
      else
        error("Metadata '" .. name .. "' must be a plain text string (found formatted inline " .. tostring(inl.t) .. ")")
      end
    end
    return table.concat(parts)
  end
  error("Metadata '" .. name .. "' must be a scalar text string (found " .. tostring(t) .. ")")
end

local function extract_bool_meta(val, name)
  local t = pandoc.utils.type(val)
  if t == "boolean" then
    return val
  end
  local s = trim(extract_text_meta(val, name)):lower()
  if s == "true" then
    return true
  end
  if s == "false" then
    return false
  end
  error("Metadata '" .. name .. "' must be boolean true or false (got '" .. s .. "')")
end

local function validate_sha(raw, source)
  local cleaned = trim(raw or "")
  if #cleaned ~= 40 or not cleaned:match("^[0-9a-fA-F]+$") then
    error("Invalid paper revision from " .. source .. ": expected 40-hex SHA, got '" .. cleaned .. "'")
  end
  return cleaned:lower()
end

local function git_pipe(args)
  local ok, out = pcall(pandoc.pipe, "git", args, "")
  if not ok then
    return nil
  end
  return trim(out)
end

local function file_exists(path)
  local f = io.open(path, "r")
  if f then
    f:close()
    return true
  end
  return false
end

local ALLOWED_REMOTES = {
  ["https://github.com/frdminc/tendcf"] = true,
  ["http://github.com/frdminc/tendcf"] = true,
  ["ssh://git@github.com/frdminc/tendcf"] = true,
  ["git@github.com:frdminc/tendcf"] = true,
  ["https://github.com/djbclark/tendcf"] = true,
  ["http://github.com/djbclark/tendcf"] = true,
  ["ssh://git@github.com/djbclark/tendcf"] = true,
  ["git@github.com:djbclark/tendcf"] = true,
}

local function has_tendcf_remote(toplevel)
  local ok_n, raw_names = pcall(pandoc.pipe, "git", {"-C", toplevel, "remote"}, "")
  if not ok_n or not raw_names or raw_names == "" then
    return false
  end
  for remote in raw_names:gmatch("[^\r\n]+") do
    if remote ~= "" then
      for _, extra in ipairs({{"--all"}, {"--push", "--all"}}) do
        local args = {"-C", toplevel, "remote", "get-url"}
        for _, a in ipairs(extra) do
          args[#args + 1] = a
        end
        args[#args + 1] = remote
        local ok_u, raw_urls = pcall(pandoc.pipe, "git", args, "")
        if ok_u and raw_urls and raw_urls ~= "" then
          for url in raw_urls:gmatch("[^\r\n]+") do
            local norm = url:lower():gsub("/+$", "")
            if norm:sub(-4) == ".git" then
              norm = norm:sub(1, -5)
            end
            if ALLOWED_REMOTES[norm] then
              return true
            end
          end
        end
      end
    end
  end
  return false
end

local function probe_tendcf_git()
  local toplevel = git_pipe({"-C", dir, "rev-parse", "--show-toplevel"})
  if not toplevel or toplevel == "" then
    return nil, nil
  end
  -- Refuse to inherit HEAD from an unrelated enclosing git repository (even one that
  -- happens to contain a similarly named file): require sentinel, tracked filter, and
  -- a recognized tendcf remote.
  if not file_exists(pandoc.path.join({toplevel, "policy", "tendcf_services.cf"})) then
    return nil, nil
  end
  if not git_pipe({"-C", dir, "ls-files", "--error-unmatch", script_name}) then
    return nil, nil
  end
  if not has_tendcf_remote(toplevel) then
    return nil, nil
  end
  local ok_p, raw_prefix = pcall(pandoc.pipe, "git", {"-C", dir, "rev-parse", "--show-prefix"}, "")
  if not ok_p then
    return nil, nil
  end
  return toplevel, trim(raw_prefix)
end

local function resolve_rev(meta, toplevel)
  if meta.paper_rev ~= nil then
    return validate_sha(extract_text_meta(meta.paper_rev, "paper_rev"), "metadata paper_rev")
  end
  local env_rev = os.getenv("PAPER_REV")
  if env_rev ~= nil and env_rev ~= "" then
    return validate_sha(env_rev, "PAPER_REV")
  end
  if not toplevel then
    error(
      "Cannot resolve tendcf git revision for " .. dir
        .. "; pass -M paper_rev=<40-hex> or set PAPER_REV for detached builds"
    )
  end
  local rev = git_pipe({"-C", dir, "rev-parse", "HEAD"})
  if not rev then
    error("git rev-parse HEAD failed in " .. dir .. "; pass -M paper_rev=<40-hex> or set PAPER_REV")
  end
  local strict = false
  if meta.strict_clean ~= nil then
    strict = extract_bool_meta(meta.strict_clean, "strict_clean")
  end
  local ok_st, raw_dirty = pcall(
    pandoc.pipe,
    "git",
    {"-C", toplevel, "status", "--porcelain", "--untracked-files=normal"},
    ""
  )
  if not ok_st then
    if strict then
      error("git status failed under strict_clean=true; pass -M paper_rev=<40-hex>")
    end
    io.stderr:write("standalone-paper.lua: warning: git status probe failed; permalinks point to HEAD " .. rev .. "\n")
  else
    local dirty = trim(raw_dirty)
    if dirty ~= "" then
      if strict then
        error("Refusing git fallback on dirty or untracked working tree (strict_clean=true); pass -M paper_rev=<40-hex>")
      end
      io.stderr:write("standalone-paper.lua: warning: working tree has uncommitted or untracked changes; permalinks point to HEAD " .. rev .. "\n")
    end
  end
  return validate_sha(rev, "git rev-parse HEAD")
end

local function check_safe_rel_chars(raw, label, original)
  if raw:match("^/") or raw:match("^[%a]:[/\\]") or raw:find("\\", 1, true) or raw:find("\0", 1, true) then
    error("Unsupported absolute, drive-qualified, or non-POSIX path in " .. label .. ": '" .. original .. "'")
  end
  local lower = raw:lower()
  if lower:find("%2e", 1, true) or lower:find("%2f", 1, true) or lower:find("%5c", 1, true) then
    error("Encoded path traversal or separator in " .. label .. ": '" .. original .. "'")
  end
end

local function validate_rel_dir(raw, source)
  local trimmed = trim(raw or "")
  if trimmed == "" then
    return ""
  end
  if trimmed:find("?", 1, true) or trimmed:find("#", 1, true) then
    error("URL query/fragment delimiter forbidden in base directory from " .. source .. ": '" .. trimmed .. "'")
  end
  check_safe_rel_chars(trimmed, "base directory (" .. source .. ")", trimmed)
  local cleaned = trimmed:gsub("/+$", "")
  if cleaned == "" then
    error("Invalid base directory from " .. source .. ": '" .. trimmed .. "'")
  end
  local segs = {}
  for seg in cleaned:gmatch("[^/]+") do
    if seg == "." or seg == ".." then
      error("Invalid segment '" .. seg .. "' in base directory from " .. source .. ": '" .. trimmed .. "'")
    end
    segs[#segs + 1] = seg
  end
  return table.concat(segs, "/")
end

local function resolve_base_dir(meta, git_prefix)
  if meta.paper_base_dir ~= nil then
    return validate_rel_dir(extract_text_meta(meta.paper_base_dir, "paper_base_dir"), "metadata paper_base_dir")
  end
  if git_prefix ~= nil then
    return validate_rel_dir(git_prefix, "git rev-parse --show-prefix")
  end
  return "docs/paper"
end

local function normalize_repo_path(base_dir, target)
  local path_part, suffix = target:match("^([^?#]*)(.*)$")
  if not path_part or path_part == "" then
    error("Relative link has empty path: " .. target)
  end
  check_safe_rel_chars(path_part, "relative link target", target)

  local stack = {}
  if base_dir ~= "" then
    for seg in base_dir:gmatch("[^/]+") do
      stack[#stack + 1] = seg
    end
  end
  for seg in path_part:gmatch("[^/]+") do
    if seg == "" or seg == "." then
      -- no-op
    elseif seg == ".." then
      if #stack == 0 then
        error("Relative link escapes repository root: " .. target)
      end
      table.remove(stack)
    else
      stack[#stack + 1] = seg
    end
  end
  if #stack == 0 then
    error("Relative link resolves to empty repository path: " .. target)
  end
  return table.concat(stack, "/") .. (suffix or "")
end

local function block_lines(block)
  local lines = {}
  local cur = {}
  local function flush()
    lines[#lines + 1] = trim(table.concat(cur))
    cur = {}
  end
  pandoc.walk_block(block, {
    SoftBreak = function() flush() end,
    LineBreak = function() flush() end,
    Space = function() cur[#cur + 1] = " " end,
    Str = function(el) cur[#cur + 1] = el.text end,
    Code = function(el) cur[#cur + 1] = el.text end,
  })
  flush()
  return lines
end

local function check_citations(blocks, max_ref)
  local strip_code = {
    Code = function() return {} end,
  }
  local function verify_num(n, raw)
    if n < 1 or n > max_ref then
      error("Paper cites reference [" .. tostring(n) .. "] in '" .. raw .. "' outside bibliography range 1.." .. tostring(max_ref))
    end
  end

  for _, block in ipairs(blocks) do
    if block.t ~= "CodeBlock" then
      local cleaned = pandoc.walk_block(block, strip_code)
      local text = pandoc.utils.stringify(cleaned)
      for bracket in text:gmatch("%[[^%[%]]+%]") do
        -- Normalize complete 3-byte UTF-8 en-dash (U+2013) to ASCII hyphen before range matching.
        local norm = bracket:gsub("\226\128\147", "-")
        local single = norm:match("^%[(%d+)%]$")
        if single then
          verify_num(tonumber(single), bracket)
        else
          local with_sec = norm:match("^%[(%d+),%s*§")
          if with_sec then
            verify_num(tonumber(with_sec), bracket)
          else
            local lo, hi = norm:match("^%[(%d+)%s*%-%s*(%d+)%]$")
            if lo and hi then
              local a, b = tonumber(lo), tonumber(hi)
              if a > b then
                error("Inverted citation range in '" .. bracket .. "'")
              end
              verify_num(a, bracket)
              verify_num(b, bracket)
            elseif norm:match("^%[%d+%s*,%s*%d+[%d%s,]*%]$") then
              for num in norm:gmatch("%d+") do
                verify_num(tonumber(num), bracket)
              end
            end
          end
        end
      end
    end
  end
end

function Pandoc(paper)
  local ref_path = pandoc.path.join({dir, "tendcf-references.md"})
  local file = assert(io.open(ref_path, "r"), "Failed to open shared bibliography: " .. ref_path)
  local shared = pandoc.read(file:read("*a"), "markdown-smart")
  file:close()

  local in_references = false
  local entry_count = 0
  local ref_blocks = {}
  for _, block in ipairs(shared.blocks) do
    if block.t == "Header" and block.level <= 2 then
      if in_references then break end
      in_references = pandoc.utils.stringify(block.content) == "References"
    elseif in_references then
      if block.t ~= "Para" then
        error("Bibliography entry in tendcf-references.md must be a top-level paragraph (found " .. tostring(block.t) .. ")")
      end
      local lines = block_lines(block)
      local first_line = lines[1] or ""
      local num_str = first_line:match("^%[(%d+)%]")
      if not num_str then
        error("Non-numbered block in References section of tendcf-references.md: " .. first_line:sub(1, 80))
      end
      for idx = 2, #lines do
        if lines[idx]:match("^%[%d+%]") then
          error(
            "Multiple bibliography entries in one paragraph of tendcf-references.md (missing blank line before '"
              .. lines[idx]:sub(1, 40) .. "')"
          )
        end
      end
      local num = tonumber(num_str)
      entry_count = entry_count + 1
      if num ~= entry_count then
        error(
          "Bibliography numbering gap or out-of-order entry in tendcf-references.md: expected ["
            .. tostring(entry_count) .. "], found [" .. tostring(num) .. "]"
        )
      end
      ref_blocks[#ref_blocks + 1] = block
    end
  end
  assert(entry_count > 0, "No numbered bibliography entries found in tendcf-references.md")

  -- Verify all prose citations in the paper body fall within 1..entry_count before appending references.
  check_citations(paper.blocks, entry_count)
  for _, block in ipairs(ref_blocks) do
    paper.blocks:insert(block)
  end

  -- Detached PDFs should resolve repository links even when opened outside the checkout.
  local toplevel, git_prefix = probe_tendcf_git()
  local rev = resolve_rev(paper.meta, toplevel)
  local base_dir = resolve_base_dir(paper.meta, git_prefix)

  local function permalink(link)
    local t = link.target
    if t:match("^[%a]:[/\\]") then
      error("Drive-qualified link target is not portable: " .. t)
    end
    if not t:match("^[%a][%w+.-]*:") and not t:match("^#") and not t:match("^//") then
      local rel_path = normalize_repo_path(base_dir, t)
      link.target = "https://github.com/frdminc/tendcf/blob/" .. rev .. "/" .. rel_path
    end
    return link
  end
  return paper:walk({Link = permalink})
end

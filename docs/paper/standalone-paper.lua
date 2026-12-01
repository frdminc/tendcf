-- Pandoc filter for the academic PDF. The GitHub edition links to the same bibliography.
-- Supports explicit `-M paper_rev=<40-hex>` or `PAPER_REV=<40-hex>` (and optional
-- `-M paper_base_dir=<relpath>`) for detached source packets outside a git checkout.
local dir = pandoc.path.directory(PANDOC_SCRIPT_FILE)

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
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

local function probe_tendcf_git()
  local toplevel = git_pipe({"-C", dir, "rev-parse", "--show-toplevel"})
  if not toplevel or toplevel == "" then
    return nil, nil
  end
  -- Refuse to inherit HEAD from an unrelated enclosing git repository when a
  -- detached source packet is unpacked inside another checkout.
  if not file_exists(pandoc.path.join({toplevel, "policy", "tendcf_services.cf"})) then
    return nil, nil
  end
  local prefix = git_pipe({"-C", dir, "rev-parse", "--show-prefix"})
  return toplevel, prefix
end

local function resolve_rev(meta, toplevel)
  if meta.paper_rev ~= nil then
    return validate_sha(pandoc.utils.stringify(meta.paper_rev), "metadata paper_rev")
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
  local dirty = git_pipe({"-C", toplevel, "status", "--porcelain", "--untracked-files=no"})
  if dirty and dirty ~= "" then
    if meta.strict_clean and pandoc.utils.stringify(meta.strict_clean) == "true" then
      error("Refusing git fallback on dirty working tree (strict_clean=true); pass -M paper_rev=<40-hex>")
    end
    io.stderr:write("standalone-paper.lua: warning: working tree has uncommitted changes; permalinks point to HEAD " .. rev .. "\n")
  end
  return validate_sha(rev, "git rev-parse HEAD")
end

local function validate_rel_dir(raw, source)
  local cleaned = trim(raw or ""):gsub("/+$", "")
  if cleaned:match("^/") or cleaned:find("\\", 1, true) or cleaned:find("\0", 1, true) then
    error("Invalid base directory from " .. source .. ": '" .. cleaned .. "'")
  end
  local segs = {}
  for seg in cleaned:gmatch("[^/]+") do
    if seg == "." or seg == ".." then
      error("Invalid segment '" .. seg .. "' in base directory from " .. source .. ": '" .. cleaned .. "'")
    end
    segs[#segs + 1] = seg
  end
  return table.concat(segs, "/")
end

local function resolve_base_dir(meta, git_prefix)
  if meta.paper_base_dir ~= nil then
    return validate_rel_dir(pandoc.utils.stringify(meta.paper_base_dir), "metadata paper_base_dir")
  end
  if git_prefix ~= nil and git_prefix ~= "" then
    return validate_rel_dir(git_prefix, "git rev-parse --show-prefix")
  end
  return "docs/paper"
end

local function normalize_repo_path(base_dir, target)
  local path_part, suffix = target:match("^([^?#]*)(.*)$")
  if not path_part or path_part == "" then
    error("Relative link has empty path: " .. target)
  end
  if path_part:match("^/") or path_part:find("\\", 1, true) or path_part:find("\0", 1, true) then
    error("Unsupported absolute or non-POSIX relative link target: " .. target)
  end
  local lower = path_part:lower()
  if lower:find("%2e", 1, true) or lower:find("%2f", 1, true) or lower:find("%5c", 1, true) then
    error("Encoded path traversal or separator in relative link target: " .. target)
  end

  local stack = {}
  for seg in base_dir:gmatch("[^/]+") do
    stack[#stack + 1] = seg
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
      for bracket in text:gmatch("%[[^%]]+%]") do
        local single = bracket:match("^%[(%d+)%]$")
        if single then
          verify_num(tonumber(single), bracket)
        else
          local with_sec = bracket:match("^%[(%d+),%s*§")
          if with_sec then
            verify_num(tonumber(with_sec), bracket)
          else
            local lo, hi = bracket:match("^%[(%d+)%s*[–-]%s*(%d+)%]$")
            if lo and hi then
              local a, b = tonumber(lo), tonumber(hi)
              if a > b then
                error("Inverted citation range in '" .. bracket .. "'")
              end
              verify_num(a, bracket)
              verify_num(b, bracket)
            elseif bracket:match("^%[%d+%s*,%s*%d+[%d%s,]*%]$") then
              for num in bracket:gmatch("%d+") do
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
      local text = trim(pandoc.utils.stringify(block))
      local num_str = text:match("^%[(%d+)%]")
      if not num_str then
        error("Non-numbered block in References section of tendcf-references.md: " .. text:sub(1, 80))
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
    if not link.target:match("^[%a][%w+.-]*:") and not link.target:match("^#") and not link.target:match("^//") then
      local rel_path = normalize_repo_path(base_dir, link.target)
      link.target = "https://github.com/frdminc/tendcf/blob/" .. rev .. "/" .. rel_path
    end
    return link
  end
  return paper:walk({Link = permalink})
end

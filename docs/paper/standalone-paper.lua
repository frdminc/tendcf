-- Pandoc filter for the academic PDF. The GitHub edition links to the same bibliography.
local dir = pandoc.path.directory(PANDOC_SCRIPT_FILE)

function Pandoc(paper)
  local file = assert(io.open(pandoc.path.join({dir, "tendcf-references.md"}), "r"))
  local shared = pandoc.read(file:read("*a"), "markdown-smart")
  file:close()

  local in_references = false
  local entries = 0
  for _, block in ipairs(shared.blocks) do
    if block.t == "Header" and block.level <= 2 then
      if in_references then break end
      in_references = pandoc.utils.stringify(block.content) == "References"
    elseif in_references then
      paper.blocks:insert(block)
      entries = entries + 1
    end
  end
  assert(entries > 0, "No bibliography entries found in tendcf-references.md")

  -- Detached PDFs should resolve repository links even when opened outside the checkout.
  local rev = pandoc.pipe("git", {"-C", dir, "rev-parse", "HEAD"}, ""):match("^%x+")
  local function permalink(link)
    if not link.target:match("^[%a][%w+.-]*:") and not link.target:match("^#") then
      local path = "docs/paper/" .. link.target
      while path:match("[^/]+/%.%./") do
        path = path:gsub("[^/]+/%.%./", "", 1)
      end
      link.target = "https://github.com/frdminc/tendcf/blob/" .. rev .. "/" .. path
    end
    return link
  end
  return paper:walk({Link = permalink})
end

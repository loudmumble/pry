package ai

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Model selection.
//
// pry does not ship a list of "current" model names: any such list is out of
// date within months. Instead every provider is asked which models it serves
// (Ollama /api/tags, the OpenAI-compatible /models used by OpenAI, Gemini,
// llama.cpp, LM Studio, vLLM and others, and Anthropic's /v1/models), and a
// model setting of "auto" picks the best of those for the job at hand. A new
// model release is picked up as soon as the provider lists it, and a local
// server is used with whatever the user has pulled or loaded.
//
// An explicit model name always wins while the provider still offers it.

// AutoModel is the model setting that means "pick the best available model".
// "auto:<role>" picks for a role (see the Role* constants); "" also means auto.
const AutoModel = "auto"

// Roles a model can be picked for.
const (
	RoleChat         = ""             // general analysis and chat
	RoleOrchestrator = "orchestrator" // planning, strongest reasoning
	RoleCoder        = "coder"        // payloads and exploit code
	RoleOracle       = "oracle"       // fast yes/no and JSON decisions
	RoleSecurity     = "security"     // vulnerability analysis and reports
	RoleCritique     = "critique"     // independent review
)

// ParseAutoModel reports whether model asks for automatic selection and, if
// so, which role it is for.
func ParseAutoModel(model string) (bool, string) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" || m == AutoModel {
		return true, RoleChat
	}
	if strings.HasPrefix(m, AutoModel+":") {
		return true, strings.TrimPrefix(m, AutoModel+":")
	}
	return false, ""
}

// AutoModelFor returns the model setting that picks automatically for role.
func AutoModelFor(role string) string {
	if role == "" {
		return AutoModel
	}
	return AutoModel + ":" + role
}

// nonChat matches models a provider lists that cannot hold a chat: embedding,
// speech, image and video models, moderation and reranking models, and
// OpenAI models that are only served by the Responses API.
var nonChat = regexp.MustCompile(`(?i)(embed|whisper|tts|dall-e|davinci|babbage|moderation|transcri|audio|realtime|image|imagen|veo|sora|rerank|guard|codex|computer-use|deep-research|search|aqa|nomic|bge-|mxbai|minilm|clip|ocr|-live|native-audio)`)

var responsesOnly = regexp.MustCompile(`(?i)^(o\d+|gpt-[\d.]+)-pro\b`)

// IsChatModel reports whether name looks like a model that can chat.
func IsChatModel(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	base := baseModelName(name)
	return !nonChat.MatchString(base) && !responsesOnly.MatchString(base)
}

// baseModelName strips the "models/" prefix Gemini uses and an organisation
// prefix such as "Qwen/" or "meta-llama/" used by vLLM and OpenRouter.
func baseModelName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, "models/")
	if i := strings.LastIndex(n, "/"); i >= 0 {
		n = n[i+1:]
	}
	return n
}

// ModelTraits is what can be read from a model name.
type ModelTraits struct {
	Name       string
	Family     string  // e.g. "claude", "gpt", "qwen", "llama", "mistral"
	Version    float64 // e.g. 4.5 for claude-opus-4-5, 3.5 for qwen3.5
	HasVersion bool
	Params     float64 // billions of parameters; 0 when unknown
	Tier       float64 // 1 for flagship names (opus, pro, ultra, large), 0 for small ones
	Date       int     // release date as yyyymmdd (yymm00 for 4-digit tags); 0 when unknown
	Coder      bool
	Reasoning  bool
	Preview    bool
}

var (
	reDate8    = regexp.MustCompile(`(?:^|[^0-9])((?:19|20)\d{2})-?(0[1-9]|1[0-2])-?([0-3]\d)(?:[^0-9]|$)`)
	reDate4    = regexp.MustCompile(`(?:^|[^0-9.])(\d{4})(?:[^0-9.]|$)`)
	reMoE      = regexp.MustCompile(`(\d+(?:\.\d+)?)x(\d+(?:\.\d+)?)b(?:[^a-z]|$)`)
	reParamsB  = regexp.MustCompile(`(?:^|[^a-z0-9.])(\d+(?:\.\d+)?)b(?:[^a-z]|$)`)
	reParamsM  = regexp.MustCompile(`(?:^|[^a-z0-9.])(\d+)m(?:[^a-z]|$)`)
	reActive   = regexp.MustCompile(`(?:^|[^a-z])a\d+(?:\.\d+)?b(?:[^a-z]|$)`)
	reQuant    = regexp.MustCompile(`(?i)(q\d(?:_[a-z0-9]+)*|fp\d+|bf16|int\d|\d+bit|gguf|awq|gptq|mlx|\d+k\b)`)
	reVersion  = regexp.MustCompile(`(\d+)(?:[._-](\d{1,2}))?(?:[^0-9]|$)`)
	reFamily   = regexp.MustCompile(`^[a-z]+`)
	reCoder    = regexp.MustCompile(`(coder|codestral|devstral|codegemma|codellama|(?:^|[-_.])code(?:[-_.]|$))`)
	reThinking = regexp.MustCompile(`(thinking|reason|qwq|(?:^|[^a-z])r1(?:[^0-9]|$)|^o\d)`)
	reHeavy    = regexp.MustCompile(`(opus|ultra|(?:^|[-_.])pro(?:[-_.]|$)|(?:^|[-_.])max(?:[-_.]|$)|large|plus)`)
	reLight    = regexp.MustCompile(`(haiku|(?:^|[-_.\d])mini(?:$|[-_.:\d])|flash|(?:^|[-_.\d])(?:lite|small|nano|tiny|fast|instant|air)(?:$|[-_.:\d]))`)
	reTiny     = regexp.MustCompile(`(?:^|[-_.\d])(nano|lite|tiny)(?:$|[-_.:\d])`)
	reSnapshot = regexp.MustCompile(`^(?:\d{8}|\d{4}-\d{2}-\d{2}|\d{3,4})$`)
	rePreview  = regexp.MustCompile(`(preview|(?:^|[-_.])exp(?:erimental)?(?:[-_.]|$)|alpha|beta)`)
)

// ParseModel reads what it can from a model name.
func ParseModel(name string) ModelTraits {
	t := ModelTraits{Name: name}
	base := baseModelName(name)

	// Ollama tags carry the size: "qwen3:30b-a3b-q4_K_M".
	tag := ""
	if i := strings.Index(base, ":"); i >= 0 {
		tag = base[i+1:]
		base = base[:i]
	}
	full := base + "-" + tag

	// Release dates: 20250929, 2024-08-06, and 4-digit yymm tags (2507).
	if m := reDate8.FindStringSubmatch(full); m != nil {
		t.Date, _ = strconv.Atoi(m[1] + m[2] + m[3])
		full = strings.Replace(full, m[0], "-", 1)
	}
	for _, m := range reDate4.FindAllStringSubmatch(full, -1) {
		yy, _ := strconv.Atoi(m[1][:2])
		mm, _ := strconv.Atoi(m[1][2:])
		if t.Date == 0 && yy >= 20 && yy <= 39 && mm >= 1 && mm <= 12 {
			t.Date = (2000+yy)*10000 + mm*100
		}
		full = strings.Replace(full, m[1], "", 1)
	}

	// Parameter counts. Active-expert sizes ("a3b") are not the model size.
	full = reActive.ReplaceAllString(full, "-")
	if m := reMoE.FindStringSubmatch(full); m != nil {
		a, _ := strconv.ParseFloat(m[1], 64)
		b, _ := strconv.ParseFloat(m[2], 64)
		t.Params = a * b
		full = strings.Replace(full, m[0], "-", 1)
	} else if m := reParamsB.FindStringSubmatch(full); m != nil {
		t.Params, _ = strconv.ParseFloat(m[1], 64)
		full = strings.Replace(full, m[0], "-", 1)
	} else if m := reParamsM.FindStringSubmatch(full); m != nil {
		v, _ := strconv.ParseFloat(m[1], 64)
		t.Params = v / 1000
		full = strings.Replace(full, m[0], "-", 1)
	}
	full = reQuant.ReplaceAllString(full, "-")

	if m := reVersion.FindStringSubmatch(full); m != nil {
		major, _ := strconv.ParseFloat(m[1], 64)
		if major < 100 {
			t.Version = major
			if m[2] != "" {
				minor, _ := strconv.ParseFloat(m[2], 64)
				t.Version = major + minor/math.Pow(10, float64(len(m[2])))
			}
			t.HasVersion = true
		}
	}

	t.Family = modelFamily(base)
	t.Coder = reCoder.MatchString(base)
	t.Reasoning = reThinking.MatchString(base) || reThinking.MatchString(tag)
	switch {
	case reHeavy.MatchString(base):
		t.Tier = 1
	case reTiny.MatchString(base):
		t.Tier = -0.3
	case reLight.MatchString(base):
		t.Tier = 0
	default:
		t.Tier = 0.5
	}
	t.Preview = rePreview.MatchString(base)
	return t
}

// ModelFamily names the model family, so two roles can be given models from
// different families (correlated errors are what an independent review is
// meant to catch).
func ModelFamily(name string) string { return modelFamily(baseModelName(name)) }

func modelFamily(base string) string {
	f := reFamily.FindString(base)
	switch {
	case f == "" && base != "":
		return base
	case f == "o" || f == "chatgpt" || f == "gpt":
		return "gpt"
	case strings.HasSuffix(f, "stral") || f == "mixtral":
		return "mistral"
	case f == "codellama":
		return "llama"
	case f == "codegemma":
		return "gemma"
	case f == "qwq":
		return "qwen"
	case f == "command" || f == "aya":
		return "cohere"
	}
	return f
}

// scoreModel rates a model for a role; higher is better. Scores only compare
// models offered by one provider.
func scoreModel(t ModelTraits, role string, assumeParams float64) float64 {
	params := t.Params
	if params == 0 {
		params = assumeParams
	}
	size := 0.0
	if params > 0 {
		size = 1.2 * math.Log2(params+1)
	}

	s := t.Version
	switch role {
	case RoleOracle:
		// Fast and reliable at short structured answers: smaller tiers and
		// sizes up to ~14B score well, big and slow reasoning models do not.
		switch {
		case t.Tier <= 0:
			s += 1
		case t.Tier >= 1:
			s -= 0.5
		}
		if params > 0 {
			s += 1.2*math.Log2(math.Min(params, 14)+1) - 3*math.Log2(math.Max(params/14, 1))
		}
		if t.Reasoning {
			s -= 0.75
		}
	default:
		s += t.Tier + size
		if t.Reasoning {
			s += 0.25
		}
		if role == RoleCoder && t.Coder {
			s += 3
		}
	}
	if t.Preview {
		s -= 0.1
	}
	return s
}

// RankModels returns the chat models in names, best first for role.
func RankModels(names []string, role string) []string {
	type ranked struct {
		name  string
		t     ModelTraits
		score float64
	}
	var list []ranked
	seen := map[string]bool{}
	anySize := false
	for _, n := range names {
		if !IsChatModel(n) || seen[n] {
			continue
		}
		seen[n] = true
		t := ParseModel(n)
		if t.Params > 0 {
			anySize = true
		}
		list = append(list, ranked{name: n, t: t})
	}
	// On a local server most tags state their size; one that does not
	// (":latest") is usually the family's default build, around 8B.
	assume := 0.0
	if anySize {
		assume = 8
	}
	for i := range list {
		list[i].score = scoreModel(list[i].t, role, assume)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		if list[i].t.Date != list[j].t.Date {
			// An undated alias ("claude-sonnet-4-5") tracks the newest snapshot.
			if list[i].t.Date == 0 || list[j].t.Date == 0 {
				return list[i].t.Date == 0
			}
			return list[i].t.Date > list[j].t.Date
		}
		return list[i].name < list[j].name
	})
	out := make([]string, len(list))
	for i, r := range list {
		out[i] = r.name
	}
	return out
}

// PickModel returns the best model in names for role, or "" when there is
// none. Models from the families in avoid are passed over when another
// choice exists.
func PickModel(names []string, role string, avoid ...string) string {
	ranked := RankModels(names, role)
	if len(ranked) == 0 {
		return ""
	}
	if len(avoid) > 0 {
		skip := map[string]bool{}
		for _, a := range avoid {
			if a != "" {
				skip[ModelFamily(a)] = true
				skip[a] = true
			}
		}
		for _, n := range ranked {
			if !skip[ModelFamily(n)] {
				return n
			}
		}
	}
	return ranked[0]
}

// MatchModel reports whether want is served by a provider whose model list is
// available, allowing for the spellings providers accept: Ollama's implicit
// ":latest" tag, Gemini's "models/" prefix and undated aliases of dated
// snapshots ("claude-sonnet-4-5" for "claude-sonnet-4-5-20250929").
func MatchModel(available []string, want string) bool {
	w := strings.ToLower(strings.TrimSpace(want))
	w = strings.TrimPrefix(w, "models/")
	if w == "" {
		return false
	}
	for _, a := range available {
		n := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "models/"))
		switch {
		case n == w,
			n == w+":latest",
			w == n+":latest",
			strings.HasPrefix(n, w+"-") && reSnapshot.MatchString(n[len(w)+1:]):
			return true
		}
	}
	return false
}

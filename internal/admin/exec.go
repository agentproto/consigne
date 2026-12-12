package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/model"
)

// ExecReq : « consigne exec ». Argv est le MODÈLE (avec {NOM}) ; la substitution a lieu ici, jamais chez l'appelant.
type ExecReq struct {
	Secrets     []string `json:"secrets"`
	StdinSecret string   `json:"stdin_secret,omitempty"`
	StdinNL     bool     `json:"stdin_newline,omitempty"`
	Argv        []string `json:"argv"`
	Timeout     string   `json:"timeout,omitempty"`
}

// ExecResp : sortie FILTRÉE (valeurs et formes usuelles remplacées par ***).
type ExecResp struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Truncate bool   `json:"truncated,omitempty"`
}

const maxOut = 8 << 20

type capBuf struct {
	b     bytes.Buffer
	trunc bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := maxOut - c.b.Len(); len(p) > room {
		c.trunc = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return len(p), nil
	}
	return c.b.Write(p)
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func cmdLine(argv []string) string {
	s := strings.Join(argv, " ")
	if len([]rune(s)) > 300 {
		s = string([]rune(s)[:300]) + "…"
	}
	return cleanText(s, 320)
}

func (k *Core) denyExec(names []string, argv []string, why string) error {
	k.E.Audit.Record(audit.Event{Result: "exec-denied", Secret: strings.Join(names, ","), Reason: why + " : " + cmdLine(argv)})
	return errors.New("exec refusé : " + why)
}

// Exec lance la commande avec les valeurs substituées dans les arguments (ou sur l'entrée standard), sous la liste
// blanche de chaque secret, et renvoie la sortie filtrée. Les valeurs ne sont jamais dans l'environnement de l'enfant.
func (k *Core) Exec(req ExecReq) (ExecResp, error) {
	var resp ExecResp
	names := append([]string(nil), req.Secrets...)
	if req.StdinSecret != "" {
		names = append(names, req.StdinSecret)
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return resp, errors.New("exec : commande requise")
	}
	if len(names) == 0 {
		return resp, errors.New("exec : au moins un --secret ou --stdin-secret")
	}
	dedup := map[string]bool{}
	for _, n := range names {
		if dedup[n] {
			return resp, errors.New("exec : secret répété : " + n)
		}
		dedup[n] = true
	}
	if strings.Contains(req.Argv[0], "{") {
		return resp, k.denyExec(names, req.Argv, "pas de {NOM} dans le nom de la commande")
	}
	timeout := 60 * time.Second
	if req.Timeout != "" {
		d, err := time.ParseDuration(req.Timeout)
		if err != nil || d <= 0 || d > 10*time.Minute {
			return resp, errors.New("exec : --timeout entre 1s et 10m")
		}
		timeout = d
	}
	// Chemin résolu par le démon (le PATH de l'appelant ne compte pas) ; seuls les chemins absolus ou du PATH du démon.
	path := req.Argv[0]
	if !filepath.IsAbs(path) {
		if strings.Contains(path, "/") {
			return resp, k.denyExec(names, req.Argv, "chemin relatif refusé")
		}
		p, err := exec.LookPath(path)
		if err != nil {
			return resp, k.denyExec(names, req.Argv, "commande introuvable")
		}
		path = p
	}
	path, _ = filepath.Abs(path)
	path = realPath(path)

	k.mu.Lock()
	if k.v == nil || !k.v.Unlocked() {
		k.mu.Unlock()
		return resp, errors.New("coffre verrouillé")
	}
	values := map[string][]byte{}
	var all [][]byte
	var denyWhy string
	for _, n := range names {
		var meta *model.SecretMeta
		for i := range k.c.Meta.Secrets {
			if k.c.Meta.Secrets[i].Name == n {
				meta = &k.c.Meta.Secrets[i]
			}
		}
		switch {
		case meta == nil:
			denyWhy = "secret inconnu : " + n
		case meta.Sign != "":
			denyWhy = "secret composé non pris en charge : " + n
		case len(meta.Rule.ExecAllow) == 0:
			denyWhy = "aucune liste blanche exec pour " + n + " (consigne update " + n + " --exec-allow CMD[:ARGS])"
		case !execx.Allowed(meta.Rule.ExecAllow, path, req.Argv[1:], realPath):
			denyWhy = "commande ou préfixe d'arguments hors liste blanche pour " + n
		}
		if denyWhy != "" {
			break
		}
		v := append([]byte(nil), k.c.Values[n].Bytes()...)
		values[n] = v
		all = append(all, v)
	}
	k.mu.Unlock()
	wipe := func() {
		for _, v := range all {
			for i := range v {
				v[i] = 0
			}
		}
	}
	defer wipe()
	if denyWhy != "" {
		return resp, k.denyExec(names, req.Argv, denyWhy)
	}
	for _, n := range req.Secrets {
		if execx.Placeholders(req.Argv, n) == 0 {
			return resp, k.denyExec(names, req.Argv, "{"+n+"} absent des arguments")
		}
	}
	argSecrets := map[string][]byte{}
	for _, n := range req.Secrets {
		argSecrets[n] = values[n]
	}
	args, _ := execx.Substitute(req.Argv, argSecrets)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args[1:]...)
	cmd.Dir = os.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "LANG=C.UTF-8"}
	if req.StdinSecret != "" {
		in := append([]byte(nil), values[req.StdinSecret]...)
		if req.StdinNL {
			in = append(in, '\n')
		}
		cmd.Stdin = bytes.NewReader(in)
		defer func() {
			for i := range in {
				in[i] = 0
			}
		}()
	}
	var so, se capBuf
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run()
	for i := range args { // les copies en chaîne ne s'effacent pas ; on lâche au moins les références
		args[i] = ""
	}
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
		if ctx.Err() != nil {
			code = -2
		}
	}
	resp = ExecResp{ExitCode: code, Stdout: string(execx.Redact(so.b.Bytes(), all)), Stderr: string(execx.Redact(se.b.Bytes(), all)), Truncate: so.trunc || se.trunc}
	if runErr != nil && code < 0 {
		resp.Stderr += "\n" + string(execx.Redact([]byte(runErr.Error()), all))
	}
	k.E.Audit.Record(audit.Event{Result: "exec", Secret: strings.Join(names, ","), Reason: fmt.Sprintf("%s -> %s (sortie %d)", cmdLine(req.Argv), path, code)})
	return resp, nil
}

// FillReq : « consigne fill ».
type FillReq struct {
	Secret        string `json:"secret"`
	CDP           string `json:"cdp"`
	Selector      string `json:"selector"`
	PageURLPrefix string `json:"page_url_prefix,omitempty"`
}

// FillResp : jamais la valeur.
type FillResp struct {
	Origin string `json:"origin"`
	Type   string `json:"field_type"`
}

// Fill écrit un secret dans un champ de la page du navigateur (CDP), si l'hôte de la page est dans la règle.
func (k *Core) Fill(req FillReq) (FillResp, error) {
	var out FillResp
	k.mu.Lock()
	if k.v == nil || !k.v.Unlocked() {
		k.mu.Unlock()
		return out, errors.New("coffre verrouillé")
	}
	var meta *model.SecretMeta
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == req.Secret {
			m := k.c.Meta.Secrets[i]
			meta = &m
		}
	}
	var val []byte
	if meta != nil && meta.Sign == "" {
		val = append([]byte(nil), k.c.Values[req.Secret].Bytes()...)
	}
	k.mu.Unlock()
	defer func() {
		for i := range val {
			val[i] = 0
		}
	}()
	deny := func(why string) (FillResp, error) {
		k.E.Audit.Record(audit.Event{Result: "fill-denied", Secret: req.Secret, Reason: cleanText(why, 200)})
		return out, errors.New("fill refusé : " + why)
	}
	switch {
	case meta == nil:
		return deny("secret inconnu")
	case meta.Sign != "":
		return deny("secret composé non pris en charge")
	case len(meta.Rule.FillAllowHosts) == 0:
		return deny("aucun hôte de page autorisé pour ce secret (consigne update " + req.Secret + " --fill-allow-host HÔTE)")
	}
	res, err := cdp.Fill(cdp.Request{CDP: req.CDP, Selector: req.Selector, PageURLPrefix: req.PageURLPrefix, AllowHosts: meta.Rule.FillAllowHosts, FieldTypes: meta.Rule.FillFieldTypes, Value: val})
	if err != nil {
		msg := string(execx.Redact([]byte(err.Error()), [][]byte{val}))
		k.E.Audit.Record(audit.Event{Result: "fill-denied", Secret: req.Secret, Host: res.Origin, Reason: cleanText(msg, 200)})
		return out, errors.New("fill : " + msg)
	}
	k.E.Audit.Record(audit.Event{Result: "fill", Secret: req.Secret, Host: res.Origin, Reason: "champ " + res.Type + " rempli via CDP (valeur non lue)"})
	return FillResp{Origin: res.Origin, Type: res.Type}, nil
}

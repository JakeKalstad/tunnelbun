package control

import "fmt"

func (c appConnector) removalReady() bool {
	return c.ID != "" && c.Diagnostic.Context != "" && c.Diagnostic.Endpoint != "" && !c.Revoked
}
func (c appConnector) WorkspaceRemoval(ns string) string {
	if !c.removalReady() || !labelName.MatchString(ns) {
		return ""
	}
	return fmt.Sprintf("python3 deploy/remove-resource.py workspace %s %s %s %s", sh(c.ID), sh(c.Diagnostic.Context), sh(c.Diagnostic.Endpoint), sh(ns))
}
func (c appConnector) ApplicationRemoval(a appReport) string {
	if !c.removalReady() || !appName.MatchString(a.Name) || a.UID == "" {
		return ""
	}
	return fmt.Sprintf("python3 deploy/remove-resource.py application %s %s %s %s --name %s --uid %s", sh(c.ID), sh(c.Diagnostic.Context), sh(c.Diagnostic.Endpoint), sh(c.Namespace), sh(a.Name), sh(a.UID))
}

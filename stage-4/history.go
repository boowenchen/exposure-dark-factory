package main

import "sort"

type summaryTotals struct {
	Open      int
	Overdue   int
	Exploited int
	Risk      int
}

type summaryPoint struct {
	Day int
	summaryTotals
}

type summaryCategoryDelta struct {
	count    int
	severity int
}

type summaryDeploymentEvent struct {
	categories     [4]summaryCategoryDelta
	criticality    int
	hasCriticality bool
}

type summaryDeploymentTotals struct {
	criticality int
	counts      [4]int
	severity    [4]int
}

func (v summaryDeploymentTotals) weightedRisk() int {
	return v.criticality * (v.severity[0] + 10*v.severity[1] + 5*v.severity[2] + 50*v.severity[3])
}

func (v summaryDeploymentTotals) summaryCounts() summaryTotals {
	return summaryTotals{
		Open:      v.counts[0] + v.counts[1] + v.counts[2] + v.counts[3],
		Overdue:   v.counts[2] + v.counts[3],
		Exploited: v.counts[1] + v.counts[3],
	}
}

func exposureSummaryCategory(e exposure, adv *advisory, day int) int {
	overdue := day > e.FixBy
	exploited := adv.Exploited != nil && *adv.Exploited <= day
	switch {
	case overdue && exploited:
		return 3
	case overdue:
		return 2
	case exploited:
		return 1
	default:
		return 0
	}
}

func (a *app) summaryAtDay(day int) summaryTotals {
	a.summaryMu.Lock()
	defer a.summaryMu.Unlock()
	if !a.summaryCacheReady {
		a.summaryCache = buildSummaryTimeline(&a.s)
		a.summaryCacheReady = true
	}
	i := sort.Search(len(a.summaryCache), func(i int) bool { return a.summaryCache[i].Day > day }) - 1
	if i < 0 {
		return summaryTotals{}
	}
	return a.summaryCache[i].summaryTotals
}

func (a *app) currentSummary(day int) summaryTotals {
	totals := summaryTotals{Open: len(a.s.Exposures)}
	for _, e := range a.s.Exposures {
		adv := a.s.Advisories[e.AdvisoryID]
		dep := a.s.Deployments[e.DeploymentID]
		if adv == nil || dep == nil {
			continue
		}
		accepted := a.acceptedUntil(e.DeploymentID, e.AdvisoryID, day)
		overdue := day > e.OpenedDay+severityDelay(adv.Severity) && accepted == nil
		exploited := adv.Exploited != nil && *adv.Exploited <= day
		if overdue {
			totals.Overdue++
		}
		if exploited {
			totals.Exploited++
		}
		weight := dep.Criticality * adv.Severity
		if accepted != nil {
			weight = 0
		}
		if exploited {
			weight *= 10
		}
		if overdue {
			weight *= 5
		}
		totals.Risk += weight
	}
	return totals
}

// buildSummaryTimeline sweeps exposure intervals and criticality changes once. It stores
// only event-day totals, so a summary at any as_of day is a binary search over the result.
func buildSummaryTimeline(s *storedState) []summaryPoint {
	events := map[int]map[string]*summaryDeploymentEvent{}
	getEvent := func(day int, deploymentID string) *summaryDeploymentEvent {
		byDeployment := events[day]
		if byDeployment == nil {
			byDeployment = map[string]*summaryDeploymentEvent{}
			events[day] = byDeployment
		}
		ev := byDeployment[deploymentID]
		if ev == nil {
			ev = &summaryDeploymentEvent{}
			byDeployment[deploymentID] = ev
		}
		return ev
	}
	addCategory := func(day int, deploymentID string, category, count, severity int) {
		if day < 0 || day > s.Highest {
			return
		}
		delta := &getEvent(day, deploymentID).categories[category]
		delta.count += count
		delta.severity += count * severity
	}
	if s.Highest < 0 {
		return []summaryPoint{{Day: 0}}
	}
	if _, ok := events[0]; !ok {
		events[0] = map[string]*summaryDeploymentEvent{}
	}
	if _, ok := events[s.Highest]; !ok {
		events[s.Highest] = map[string]*summaryDeploymentEvent{}
	}

	for _, e := range s.ExposureHistory {
		adv := s.Advisories[e.AdvisoryID]
		if adv == nil || e.OpenedDay > s.Highest {
			continue
		}
		closeDay := s.Highest
		hasClose := e.ClosedDay != nil
		if hasClose {
			closeDay = *e.ClosedDay
		}
		days := []int{e.OpenedDay}
		if hasClose {
			days = append(days, closeDay)
		}
		beforeClose := func(d int) bool { return !hasClose || d < closeDay }
		if overdueDay := e.FixBy + 1; overdueDay > e.OpenedDay && beforeClose(overdueDay) && overdueDay <= s.Highest {
			days = append(days, overdueDay)
		}
		if adv.Exploited != nil && *adv.Exploited > e.OpenedDay && beforeClose(*adv.Exploited) && *adv.Exploited <= s.Highest {
			days = append(days, *adv.Exploited)
		}
		sort.Ints(days)
		unique := days[:0]
		for _, d := range days {
			if len(unique) == 0 || unique[len(unique)-1] != d {
				unique = append(unique, d)
			}
		}
		active := false
		previousCategory := 0
		for _, d := range unique {
			nowActive := d >= e.OpenedDay && (!hasClose || d < closeDay)
			if nowActive {
				category := exposureSummaryCategory(e, adv, d)
				if !active {
					addCategory(d, e.DeploymentID, category, 1, adv.Severity)
				} else if category != previousCategory {
					addCategory(d, e.DeploymentID, previousCategory, -1, adv.Severity)
					addCategory(d, e.DeploymentID, category, 1, adv.Severity)
				}
				previousCategory = category
			} else if active {
				addCategory(d, e.DeploymentID, previousCategory, -1, adv.Severity)
			}
			active = nowActive
		}
	}

	initialCriticality := make(map[string]int, len(s.Deployments))
	for id, d := range s.Deployments {
		initialCriticality[id] = d.Criticality
		if initial, ok := s.InitialDeployments[id]; ok {
			initialCriticality[id] = initial.Criticality
		}
	}
	changes := append([]changeRecord(nil), s.Changes...)
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Day < changes[j].Day })
	for _, ch := range changes {
		if ch.Criticality == nil || ch.Day > s.Highest {
			continue
		}
		if _, ok := s.Deployments[ch.DeploymentID]; !ok {
			continue
		}
		ev := getEvent(ch.Day, ch.DeploymentID)
		ev.criticality = *ch.Criticality
		ev.hasCriticality = true
	}

	dayKeys := make([]int, 0, len(events))
	for d := range events {
		dayKeys = append(dayKeys, d)
	}
	sort.Ints(dayKeys)
	depTotals := make(map[string]*summaryDeploymentTotals, len(s.Deployments))
	for id, c := range initialCriticality {
		depTotals[id] = &summaryDeploymentTotals{criticality: c}
	}
	totals := summaryTotals{}
	points := make([]summaryPoint, 0, len(dayKeys))
	for _, day := range dayKeys {
		for id, ev := range events[day] {
			v := depTotals[id]
			if v == nil {
				continue
			}
			before := v.summaryCounts()
			beforeRisk := v.weightedRisk()
			for category, delta := range ev.categories {
				v.counts[category] += delta.count
				v.severity[category] += delta.severity
			}
			after := v.summaryCounts()
			afterRisk := v.weightedRisk()
			totals.Open += after.Open - before.Open
			totals.Overdue += after.Overdue - before.Overdue
			totals.Exploited += after.Exploited - before.Exploited
			totals.Risk += afterRisk - beforeRisk
			if ev.hasCriticality {
				weighted := v.severity[0] + 10*v.severity[1] + 5*v.severity[2] + 50*v.severity[3]
				totals.Risk += (ev.criticality - v.criticality) * weighted
				v.criticality = ev.criticality
			}
		}
		points = append(points, summaryPoint{Day: day, summaryTotals: totals})
	}
	return points
}

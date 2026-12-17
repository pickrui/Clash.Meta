package statistic

import "time"

type UsageMeter interface {
	Count(upload bool, size int64)
}

var NewUsageMeter func(info *TrackerInfo, direct bool) UsageMeter

func (m *Manager) ResetWithUsage(reset func()) {
	m.TryResetWithUsage(func() bool {
		reset()
		return true
	})
}

func (m *Manager) TryResetWithUsage(reset func() bool) bool {
	m.usageMu.Lock()
	defer m.usageMu.Unlock()
	if !reset() {
		return false
	}
	m.ResetStatistic()
	return true
}

func (t *TrackerInfo) startUsage(m *Manager, direct bool, up, down int64) {
	m.usageMu.RLock()
	defer m.usageMu.RUnlock()
	if NewUsageMeter != nil {
		t.meter = NewUsageMeter(t, direct)
	}
	t.record(m, direct, true, up)
	t.record(m, direct, false, down)
}

func (t *TrackerInfo) countUsage(m *Manager, direct, upload bool, size int64) {
	m.usageMu.RLock()
	t.record(m, direct, upload, size)
	m.usageMu.RUnlock()
}

func (t *TrackerInfo) record(m *Manager, direct, upload bool, size int64) {
	if size <= 0 {
		return
	}
	if upload {
		m.PushUploaded(direct, size)
	} else {
		m.PushDownloaded(direct, size)
	}
	if t.meter != nil {
		t.meter.Count(upload, size)
	}
}

type RequestNotify func(c Tracker)

var DefaultRequestNotify RequestNotify

var IsDirect = func(name string) bool { return name == "DIRECT" }

func (m *Manager) TotalTraffic(onlyProxy bool) (up, down int64) {
	if onlyProxy {
		return m.proxyUploadTotal.Load(), m.proxyDownloadTotal.Load()
	}
	return m.uploadTotal.Load(), m.downloadTotal.Load()
}

func (m *Manager) NowTraffic(onlyProxy bool) (up, down int64) {
	rates := m.sampleRates(time.Now())
	if onlyProxy {
		return rates[2], rates[3]
	}
	return rates[0], rates[1]
}

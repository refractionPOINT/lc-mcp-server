package tools

import (
	"context"
	"fmt"
	"maps"
	"slices"

	lc "github.com/refractionPOINT/go-limacharlie/limacharlie"
)

// MaxSensorsBytes is how large a list of sensors can be, about 100,000 of them. It
// is above MaxResultBytes because real lists come close to that, and because
// sensors are small records that all look alike: 20 lists of this size at once fit
// in an instance.
const MaxSensorsBytes = 16 << 20

// SensorsCutNote is for the description of a tool that answers with
// CollectSensors.
const SensorsCutNote = " A list above 16 MiB (about 100,000 sensors) is cut: it then has has_more true, a 'truncated_reason' and a 'note' saying how to get the rest."

// CollectSensors lists sensors page by page and keeps row(sensor) for each, or
// nothing when that is nil, until the rows reach MaxSensorsBytes or there are no
// more sensors. cut says that there are more.
// Unlike the SDK's ListSensors it never holds more than one page: an
// organization can have hundreds of thousands of sensors.
func CollectSensors(ctx context.Context, org *lc.Organization, opts lc.ListSensorsOptions, row func(*lc.Sensor) map[string]interface{}) (rows *BoundedRows, cut bool, err error) {
	rows = NewBoundedRows(MaxSensorsBytes, 0)
	kept := map[string]struct{}{} // a sensor can be on two pages
	token := ""
	for {
		page, next, err := org.ListSensorsFromSelectorIteratively(ctx, opts.Selector, token, lc.ListSensorsIterativeOptions{OnlineOnly: opts.OnlineOnly})
		if err != nil {
			return nil, false, err
		}
		for _, sid := range slices.Sorted(maps.Keys(page)) {
			if _, ok := kept[sid]; ok {
				continue
			}
			r := row(page[sid])
			if r == nil {
				continue
			}
			ok, err := rows.Add(r)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				logCut(ctx, limitSensorsBytes, MaxSensorsBytes, rows.Len(), rows.Bytes)
				return rows, true, nil
			}
			kept[sid] = struct{}{}
		}
		if next == "" {
			return rows, false, nil
		}
		token = next
	}
}

// SetSensorsCut is SetTruncation for a result of CollectSensors.
func SetSensorsCut(out map[string]interface{}, cut bool, rows int, narrow string) {
	if !cut {
		return
	}
	out["has_more"] = true
	out["truncated_reason"] = TruncatedMaxResultBytes
	out["note"] = fmt.Sprintf("Only %d sensors are returned because the list is too large to return whole (the size cap is %d MiB); "+
		"there are more. To see the rest, %s.", rows, MaxSensorsBytes>>20, narrow)
}

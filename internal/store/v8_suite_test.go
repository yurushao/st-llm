package store

import (
	"context"
	"testing"

	"stllm/internal/core"
)

// runObjectMetaSuite covers what migration version 8 adds: the gateway-side metadata of an owned object.
func runObjectMetaSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	t.Run("ObjectMeta", func(t *testing.T) {
		wipe(t, s)
		mk := func(id string, meta string) *core.ObjectRecord {
			o := &core.ObjectRecord{Kind: "video", ID: id, Owner: "team:t", KeyHash: "kh", DeploymentID: "d", ModelGroup: "g", Model: "m",
				CreatedAt: 1700000000, Object: []byte(`{"id":"` + id + `","status":"queued"}`)}
			if meta != "" {
				o.Meta = []byte(meta)
			}
			return o
		}
		// a row as written before version 8 (no meta) reads back with none
		if _, err := s.w.ExecContext(ctx, s.d.rebind(`INSERT INTO stllm_objects (`+objectCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
			"file", "file-old", "key:1", "kh", "", "", "", "d", "g", "m", "", "", "batch", 0, 1, 1, `{"id":"file-old"}`, 0); err != nil {
			t.Fatalf("insert pre-v8 row: %v", err)
		}
		old, err := s.GetObject(ctx, "file", "file-old")
		must(t, err)
		if old.Meta != nil || string(old.Object) != `{"id":"file-old"}` {
			t.Fatalf("pre-v8 row: meta=%q object=%s", old.Meta, old.Object)
		}

		must(t, s.PutObject(ctx, mk("video_1", `{"seconds":4,"parent":"p"}`)))
		must(t, s.PutObject(ctx, mk("video_2", "")))
		got, err := s.GetObject(ctx, "video", "video_1")
		must(t, err)
		mustEqual(t, "meta on insert", string(got.Meta), `{"seconds":4,"parent":"p"}`)
		if got2, _ := s.GetObject(ctx, "video", "video_2"); got2.Meta != nil {
			t.Fatalf("empty meta must read back as none: %q", got2.Meta)
		}

		// SetObjectMeta is the only way to change it: a later Put (a snapshot refresh, possibly from a replica
		// holding a stale copy) keeps what is stored
		must(t, s.SetObjectMeta(ctx, "video", "video_1", []byte(`{"seconds":4,"cost":1.25,"文":"本"}`)))
		upd := mk("video_1", `{"stale":true}`)
		upd.Object = []byte(`{"id":"video_1","status":"completed"}`)
		must(t, s.PutObject(ctx, upd))
		got, err = s.GetObject(ctx, "video", "video_1")
		must(t, err)
		mustEqual(t, "meta survives put", string(got.Meta), `{"seconds":4,"cost":1.25,"文":"本"}`)
		mustEqual(t, "object replaced", string(got.Object), `{"id":"video_1","status":"completed"}`)

		list, err := s.ListObjects(ctx, "video", "team:t")
		must(t, err)
		if len(list) != 2 || string(list[0].Meta) != `{"seconds":4,"cost":1.25,"文":"本"}` || list[1].Meta != nil {
			t.Fatalf("list meta: %+v", list)
		}
		must(t, s.SetObjectMeta(ctx, "video", "video_1", nil)) // cleared
		if got, _ = s.GetObject(ctx, "video", "video_1"); got.Meta != nil {
			t.Fatalf("cleared meta: %q", got.Meta)
		}
		must(t, s.SetObjectMeta(ctx, "video", "missing", []byte(`{}`))) // not an error
		// billed flag and meta are independent
		if ok, err := s.MarkObjectBilled(ctx, "video", "video_2"); err != nil || !ok {
			t.Fatalf("mark billed: %v %v", ok, err)
		}
		must(t, s.SetObjectMeta(ctx, "video", "video_2", []byte(`{"cost":2}`)))
		if got, _ = s.GetObject(ctx, "video", "video_2"); !got.Billed || string(got.Meta) != `{"cost":2}` {
			t.Fatalf("billed+meta: %+v", got)
		}
	})
}

package bac

import "testing"

func TestJudgeRead(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"email":"alice@corp.test","orders":[1,2,3]}`}
	same := Response{Status: 200, Body: owner.Body}
	denied := Response{Status: 403, Body: `{"error":"forbidden"}`}
	if v := JudgeRead(ReadInput{Owner: owner, Attacker: []Response{same, same}, Markers: []string{"alice@corp.test"}}); v.Verdict != "vulnerable" || len(v.Markers) != 1 {
		t.Fatalf("%+v", v)
	}
	if v := JudgeRead(ReadInput{Owner: owner, Attacker: []Response{denied, denied}}); v.Verdict != "not_vulnerable" {
		t.Fatalf("%+v", v)
	}
	if v := JudgeRead(ReadInput{Owner: owner, Attacker: []Response{same, denied}}); v.Verdict != "inconclusive" {
		t.Fatalf("%+v", v)
	}
	if v := JudgeRead(ReadInput{Owner: owner, Attacker: []Response{same, same}, Anonymous: &same}); v.Verdict != "not_vulnerable" {
		t.Fatalf("public resource: %+v", v)
	}
	if v := JudgeRead(ReadInput{Owner: owner, Attacker: []Response{same}}); v.Verdict != "inconclusive" {
		t.Fatalf("single run: %+v", v)
	}
}

func TestJudgeWrite(t *testing.T) {
	if v := JudgeWrite(WriteInput{Expect: "insert", Token: "zz-abc123", Before: "list", After: []string{"list zz-abc123", "list zz-abc123"}}); v.Verdict != "vulnerable" {
		t.Fatalf("%+v", v)
	}
	if v := JudgeWrite(WriteInput{Expect: "update", Token: "new-name-9", OldValue: "Alice", Before: "Alice", After: []string{"Alice"}}); v.Verdict != "not_vulnerable" {
		t.Fatalf("%+v", v)
	}
	if v := JudgeWrite(WriteInput{Expect: "delete", OldValue: "note-7", Before: "note-7", After: []string{""}}); v.Verdict != "vulnerable" {
		t.Fatalf("%+v", v)
	}
}

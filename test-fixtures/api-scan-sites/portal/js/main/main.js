/**
 * 첫 화면
 * 2013.04.02  전산정보과  최초 작성
 * 2017.03.08  전산정보과  새 소식 탭을 눌렀을 때 불러오도록 변경
 */

var gv_zoneNo = 1;
var gv_zoneTimer = null;

function fn_newsTab(tabSe) {
	fn_ajax("/main/selectNewsTab.do", { tabSe: tabSe }, function (html) {
		$(".tabs a").removeClass("on").attr("aria-selected", "false");
		$("#tab" + tabSe).addClass("on").attr("aria-selected", "true");
		$("#newsList").html(html);
	}, "html");
}

function fn_moveZone(step) {
	var items = $("#popupZone a");
	gv_zoneNo = (gv_zoneNo - 1 + step + items.length) % items.length + 1;
	items.each(function (i) {
		this.hidden = i + 1 !== gv_zoneNo;
	});
	$("#zoneNo").text(gv_zoneNo);
	clearInterval(gv_zoneTimer);
	gv_zoneTimer = setInterval(function () { fn_moveZone(1); }, 6000);
}

function fn_checkLogin(frm) {
	if (fn_isEmpty(frm.userId.value)) {
		alert("아이디를 입력해 주십시오.");
		frm.userId.focus();
		return false;
	}
	if (fn_isEmpty(frm.userPw.value)) {
		alert("비밀번호를 입력해 주십시오.");
		frm.userPw.focus();
		return false;
	}
	return true;
}

$(function () {
	gv_zoneTimer = setInterval(function () { fn_moveZone(1); }, 6000);
});

/**
 * 가온시 민원 포털 공통 함수
 *
 *   수정일        수정자        수정내용
 *  ----------    ----------    ---------------------------
 *   2013.04.02    전산정보과    최초 작성
 *   2015.10.19    전산정보과    로그인 유지 시간 표시
 *   2019.06.25    전산정보과    모바일 화면 메뉴 추가
 */

var SESSION_TIME = 600;      // 로그인 유지 시간(초)
var SESSION_CHECK = 40;      // 화면을 쓰는 동안 자동으로 연장하는 간격(초)
var SESSION_WARN = 60;       // 자동 로그아웃 안내를 띄우는 시점(초)

var gv_sessionEnd = 0;
var gv_extendTime = 0;
var gv_actionTime = 0;
var gv_sessionTimer = null;
var gv_layerOpener = null;

/* ---------------------------------------------------------------- 문자열 */

function fn_isEmpty(str) {
	return str === undefined || str === null || $.trim(String(str)) === "";
}

function fn_escape(str) {
	return String(str === undefined || str === null ? "" : str)
		.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function fn_comma(num) {
	return String(num).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function fn_lpad(num) {
	return num < 10 ? "0" + num : String(num);
}

/* ---------------------------------------------------------------- Ajax */

function fn_ajax(url, data, callback, dataType) {
	$.ajax({
		url: url,
		type: "POST",
		data: data,
		dataType: dataType || "json",
		success: callback,
		error: function (xhr) {
			if (xhr.status === 401) {
				alert("로그인이 필요한 서비스입니다. 로그인 화면으로 이동합니다.");
				fn_goLogin();
				return;
			}
			alert("처리 중 오류가 발생했습니다. 잠시 후 다시 시도해 주십시오.");
		}
	});
}

function fn_goLogin() {
	location.href = "/login/login.do?returnUrl=" + encodeURIComponent(location.pathname + location.search);
}

/* 화면에 없는 값을 폼으로 보낸다. 파일 내려받기에 쓴다 */
function fn_postForm(url, data) {
	var frm = document.createElement("form");
	frm.method = "post";
	frm.action = url;
	for (var name in data) {
		var input = document.createElement("input");
		input.type = "hidden";
		input.name = name;
		input.value = data[name];
		frm.appendChild(input);
	}
	document.body.appendChild(frm);
	frm.submit();
	document.body.removeChild(frm);
}

/* ---------------------------------------------------------------- 목록 */

/* 페이지 번호를 그린다. fnName은 번호를 눌렀을 때 부를 함수 이름이다 */
function fn_paging(target, info, fnName) {
	var cur = Number(info.currentPageNo);
	var last = Number(info.totalPageCount);
	var start = Math.floor((cur - 1) / 10) * 10 + 1;
	var html = [];
	function link(no, text, cls) {
		html.push('<a href="#" class="' + cls + '" onclick="' + fnName + '(' + no + '); return false;">' + text + '</a>');
	}
	if (cur > 1) {
		link(1, "처음", "dir first");
		link(cur - 1, "이전", "dir prev");
	}
	for (var i = start; i <= Math.min(last, start + 9); i++) {
		if (i === cur) {
			html.push('<strong title="현재 페이지">' + i + '</strong>');
		} else {
			link(i, i, "num");
		}
	}
	if (cur < last) {
		link(cur + 1, "다음", "dir next");
		link(last, "마지막", "dir last");
	}
	$(target).html(html.join(""));
}

function fn_emptyRow(target, cols, text) {
	$(target).html('<tr><td colspan="' + cols + '" class="nodata">' + text + '</td></tr>');
}

/* ---------------------------------------------------------------- 레이어 */

function fn_openLayer(id) {
	gv_layerOpener = document.activeElement;
	$("#" + id).show();
	$("#" + id + " .layer_box").focus();
}

function fn_closeLayer(id) {
	$("#" + id).hide();
	if (gv_layerOpener) {
		gv_layerOpener.focus();
		gv_layerOpener = null;
	}
}

/* ---------------------------------------------------------------- 새 창 */

function fn_popup(url, name, width, height) {
	var left = (screen.availWidth - width) / 2;
	var top = (screen.availHeight - height) / 2;
	var win = window.open(url, name, "width=" + width + ",height=" + height + ",left=" + left + ",top=" + top + ",scrollbars=yes,resizable=yes");
	if (!win) {
		alert("팝업이 차단되었습니다. 브라우저의 팝업 차단을 해제해 주십시오.");
		return;
	}
	win.focus();
}

function fn_zipPopup() {
	fn_popup("/cmm/zip/zipPopup.do", "zipPopup", 580, 640);
}

/* 우편번호 창에서 고른 주소를 받는다 */
function fn_setZip(zip, addr) {
	$("#zip").val(zip);
	$("#adres").val(addr);
	$("#detailAdres").val("").focus();
}

/* ---------------------------------------------------------------- 로그인 유지 */

function fn_startSession() {
	gv_sessionEnd = gv_extendTime = gv_actionTime = new Date().getTime();
	gv_sessionEnd += SESSION_TIME * 1000;
	$(document).on("mousemove mousedown keydown touchstart", function () {
		gv_actionTime = new Date().getTime();
	});
	gv_sessionTimer = setInterval(fn_checkSession, 1000);
}

function fn_checkSession() {
	var now = new Date().getTime();
	var remain = Math.max(0, Math.ceil((gv_sessionEnd - now) / 1000));
	$("#sessionTime").text(fn_lpad(Math.floor(remain / 60)) + ":" + fn_lpad(remain % 60));
	$("#sessionRemain").text(remain);
	if (remain <= 0) {
		clearInterval(gv_sessionTimer);
		fn_logout("timeout");
	} else if (!$("#layerSession").prop("hidden")) {
		return;
	} else if (now - gv_extendTime >= SESSION_CHECK * 1000 && gv_actionTime >= gv_extendTime) {
		fn_extendSession("Y");
	} else if (remain <= SESSION_WARN) {
		fn_openLayer("layerSession");
	}
}

function fn_extendSession(autoYn) {
	// 답을 기다리는 동안 같은 요청이 겹치지 않게 시각을 먼저 바꾼다
	gv_extendTime = new Date().getTime();
	fn_ajax("/login/extendSession.do", { autoYn: autoYn }, function (data) {
		gv_sessionEnd = new Date().getTime() + Number(data.remainSec) * 1000;
		if (!$("#layerSession").prop("hidden")) {
			fn_closeLayer("layerSession");
		}
		if (autoYn === "N") {
			alert("로그인 시간이 10분으로 연장되었습니다.");
		}
	});
}

function fn_logout(reason) {
	var frm = document.logoutForm;
	frm.reason.value = reason || "";
	frm.action = "/login/logout.do";
	frm.submit();
}

/* ---------------------------------------------------------------- 메뉴 */

function fn_toggleMenu() {
	var on = !$("#gnb").hasClass("on");
	$("#gnb").toggleClass("on", on);
	$("#btnMenu").attr("aria-expanded", on);
}

function fn_searchTotal(frm) {
	if (fn_isEmpty(frm.searchWrd.value)) {
		alert("검색어를 입력해 주십시오.");
		frm.searchWrd.focus();
		return false;
	}
	return true;
}

$(function () {
	// 큰 메뉴는 마우스를 올리거나 초점이 가면 펼친다
	$("#gnb").on("mouseover focusin", function () {
		$("#gnb").addClass("open");
	});
	$("#gnb").on("mouseleave", function () {
		$("#gnb").removeClass("open");
	});
	$("#gnb").on("focusout", function (e) {
		if (!this.contains(e.relatedTarget)) {
			$("#gnb").removeClass("open");
		}
	});
	$(document).on("keydown", function (e) {
		if (e.key !== "Escape") {
			return;
		}
		$("#gnb").removeClass("open");
		$(".layer").each(function () {
			if (!this.hidden) {
				fn_closeLayer(this.id);
			}
		});
	});
	if (document.logoutForm) {
		fn_startSession();
	}
});

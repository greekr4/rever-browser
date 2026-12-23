/**
 * 민원사무 찾기
 * 2013.04.02  전산정보과  최초 작성
 * 2016.02.11  전산정보과  엑셀 내려받기 추가
 */

/* 목록 조회 */
function fn_minwonList(pageNo) {
	var frm = document.listForm;
	frm.pageIndex.value = pageNo;
	fn_ajax("/minwon/selectMinwonList.do", $(frm).serialize(), function (data) {
		var html = [];
		$.each(data.resultList, function (i, row) {
			var view = "/minwon/minwonView.do?minwonId=" + row.minwonId;
			html.push("<tr>");
			html.push('<td class="tit"><a href="' + view + '">' + fn_escape(row.minwonNm) + "</a></td>");
			html.push('<td data-th="분야">' + fn_escape(row.cateNm) + "</td>");
			html.push('<td data-th="담당 부서">' + fn_escape(row.deptNm) + "</td>");
			html.push('<td data-th="처리 기간">' + row.prcsDaycnt + "일</td>");
			html.push('<td data-th="수수료" class="num">' + (row.fee > 0 ? fn_comma(row.fee) + "원" : "무료") + "</td>");
			html.push(row.onlineYn === "Y"
				? '<td><a href="/minwon/applyAgree.do?minwonId=' + row.minwonId + '" class="btn sm">온라인 신청</a></td>'
				: '<td><span class="visit">방문 신청</span></td>');
			html.push("</tr>");
		});
		if (html.length) {
			$("#minwonBody").html(html.join(""));
		} else {
			fn_emptyRow("#minwonBody", 6, "검색된 민원이 없습니다. 다른 검색어로 다시 검색해 주십시오.");
		}
		$("#totalCnt").text(fn_comma(data.paginationInfo.totalRecordCount));
		fn_paging("#paging", data.paginationInfo, "fn_minwonList");
	});
}

/* 분야 선택 */
function fn_cate(btn, cate) {
	$(".cate button").removeClass("on");
	$(btn).addClass("on");
	document.listForm.searchCate.value = cate;
	fn_minwonList(1);
}

function fn_reset() {
	document.listForm.searchWrd.value = "";
	fn_cate($(".cate button")[0], "");
}

/* 찾은 목록을 엑셀로 내려받기 */
function fn_excelDown() {
	var frm = document.listForm;
	fn_postForm("/minwon/excelDown.do", { searchCate: frm.searchCate.value, searchWrd: frm.searchWrd.value });
}

/* 연도별 민원 통계를 엑셀로 내려받기 */
function fn_statExcel(year) {
	if (!/^20\d{2}$/.test(year)) {
		alert("연도를 네 자리 숫자로 입력해 주십시오.");
		return;
	}
	fn_postForm("/stat/minwonStatExcel.do", { searchYear: year, searchDept: "" });
}

$(function () {
	fn_minwonList(1);
});

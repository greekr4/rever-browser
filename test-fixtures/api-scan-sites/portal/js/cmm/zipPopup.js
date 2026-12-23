/**
 * 우편번호 찾기 창
 * 2014.08.27  전산정보과  최초 작성
 */

function fn_searchZip(pageNo) {
	var keyword = $.trim($("#keyword").val());
	if (keyword.length < 2) {
		alert("두 글자 이상 입력해 주십시오.");
		$("#keyword").focus();
		return;
	}
	fn_ajax("/cmm/zip/selectZipList.do", { keyword: keyword, currentPage: pageNo, countPerPage: 6 }, function (data) {
		if (!data.resultList.length) {
			$("#zipResult").html('<p class="guide">검색된 주소가 없습니다. 도로명을 다시 확인해 주십시오.</p>');
			$("#zipPaging").html("");
			return;
		}
		var html = ['<table class="list"><caption>전체 <b>' + fn_comma(data.paginationInfo.totalRecordCount) + '</b>건</caption>'];
		html.push('<colgroup><col class="c_zip"><col></colgroup><thead><tr><th scope="col">우편번호</th><th scope="col">주소</th></tr></thead><tbody>');
		$.each(data.resultList, function (i, row) {
			html.push("<tr><td>" + row.zip + '</td><td class="tit"><a href="#" onclick="fn_choice(\'' + row.zip + "', '" + row.rnAdres + "'); return false;\">" + fn_escape(row.rnAdres) + "</a></td></tr>");
		});
		html.push("</tbody></table>");
		$("#zipResult").html(html.join(""));
		fn_paging("#zipPaging", data.paginationInfo, "fn_searchZip");
	});
}

/* 고른 주소를 부른 화면에 넣고 창을 닫는다 */
function fn_choice(zip, addr) {
	if (window.opener && !window.opener.closed) {
		window.opener.fn_setZip(zip, addr);
	}
	window.close();
}

$(document).on("keydown", function (e) {
	if (e.key === "Escape") {
		window.close();
	}
});
